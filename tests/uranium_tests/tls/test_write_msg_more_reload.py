#  Licensed to the Apache Software Foundation (ASF) under one
#  or more contributor license agreements.  See the NOTICE file
#  distributed with this work for additional information
#  regarding copyright ownership.  The ASF licenses this file
#  to you under the Apache License, Version 2.0 (the
#  "License"); you may not use this file except in compliance
#  with the License.  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
"""traffic_ctl config set of write_msg_more: New connections cork as the record says; Existing ones keep theirs."""

import hashlib
import json
import re
import sys
import time
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, OriginServer, ServiceFactory, debug_lines, debug_records, wait_for_debug_lines

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="MSG_MORE is Linux-only")

RECORD = "proxy.config.ssl.server.write_msg_more"
NET_RECORD = "proxy.config.net.write_msg_more"
CLIENT = Path(__file__).with_name("tls_record_log_client.py")
H2_DIRECTORY = Path(__file__).parents[1] / "h2"
MAX_PLAINTEXT = 16384  # SSL3_RT_MAX_PLAIN_LENGTH
LARGE = 64 * MAX_PLAINTEXT + 123  # Many records, ending in a short one.
CORK_BIO = r"cork BIO fd=\d+"
CORKED_WRITE = r"\bl=\d+ left=\d+ retry=[01] more=1\b"
LATCHED = re.compile(r"net\.write_msg_more latched fd=\d+ peer_port=(\d+)")
TAIL_PUSH = "push corked tail with TCP_CORK"
QUEUED_PUSH = "push left to queued pass"
DRAINED_PUSH = "intent event=WRITE_DRAINED more=0"
INTENT = re.compile(r"intent event=\S+ more=([01]) session=\d+")
CORK_TIMEOUT_MS = 40  # proxy.config.http2.cork.timeout
SETTLE_S = 2 * CORK_TIMEOUT_MS / 1000  # A cork timer armed before a stall has fired by then.
NEW_ATTEMPTS = 3
BULK = 64 * 1024 * 1024  # Far more than the socket holds when the client stops reading.
RESET_AFTER = 1024 * 1024


def body_of(length: int) -> str:
    return "".join(f"{i:07x}\n" for i in range(0, length, 8))[:length]


def configure_origin(services: ServiceFactory) -> OriginServer:
    origin = services.origin("origin")
    origin.add_response(
        {"headers": "GET /large HTTP/1.1\r\nHost: record.example\r\n\r\n", "body": ""},
        {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {LARGE}\r\nCache-Control: max-age=300\r\n\r\n", "body": body_of(LARGE)},
    )
    return origin


def set_record(ats: ATS, value: int, record: str = RECORD) -> None:
    """Set the record and wait until new connections read it."""
    line = re.escape(f"{record}={value} for new connections")
    seen = len(debug_lines(ats, line))
    result = ats.traffic_ctl("config", "set", record, str(value))
    assert result.returncode == 0, result.output
    wait_for_debug_lines(ats, line, seen + 1)


def check_fetches(output: str, count: int) -> None:
    report = json.loads(output.strip().splitlines()[-1])
    expected = [LARGE, hashlib.sha256(body_of(LARGE).encode()).hexdigest()]
    assert report["fetches"] == [expected] * count, {k: v for k, v in report.items() if k != "records"}


def test_write_msg_more_reload(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Flip the record 0, 1, 0 with a connection held across the first flip.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    origin = configure_origin(services)
    ats = ats_factory.create("ts", enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update({RECORD: 0, "proxy.config.ssl.max_record_size": 0, **debug_records("v_ssl|net_write_more")})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    command = [sys.executable, CLIENT, str(ats.https_port), "/large"]

    # A connection opened under 0, kept across the flip to 1, fetches before and after it.
    go_file = ats.run_directory / "go"
    held = services.process("held", [*command, "--wait-file", str(go_file)])
    held.start()
    held.wait_for_output("WAITING", timeout=30)
    set_record(ats, 1)
    go_file.touch()
    result = held.wait(timeout=30)
    assert result.returncode == 0, result.output
    check_fetches(result.stdout, 2)
    assert not debug_lines(ats, CORK_BIO), "the connection opened under 0 has a cork BIO"
    assert not debug_lines(ats, CORKED_WRITE), "the connection opened under 0 corked after the flip to 1"

    # A new connection under 1 corks; The cache hit has whole fragments to write, so its passes span several records.
    result = services.process("new-1", command).run(timeout=30)
    assert result.returncode == 0, result.output
    check_fetches(result.stdout, 1)
    assert len(debug_lines(ats, CORK_BIO)) == 1, "the connection opened under 1 has no cork BIO"
    corked = len(debug_lines(ats, CORKED_WRITE))
    assert corked > 0, "the connection opened under 1 never corked"

    # Back to 0: A new connection does not cork.
    set_record(ats, 0)
    result = services.process("new-0", command).run(timeout=30)
    assert result.returncode == 0, result.output
    check_fetches(result.stdout, 1)
    assert len(debug_lines(ats, CORK_BIO)) == 1, "the connection opened under 0 has a cork BIO"
    assert len(debug_lines(ats, CORKED_WRITE)) == corked, "the connection opened under 0 corked"


def metric(ats: ATS, name: str) -> int:
    result = ats.traffic_ctl("metric", "get", name)
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


def latched(ats: ATS, origin_port: int) -> tuple[int, int]:
    """Connections that latched the net record: (inbound, to the origin)."""
    ports = [int(LATCHED.search(line).group(1)) for line in debug_lines(ats, LATCHED.pattern)]
    return len([port for port in ports if port != origin_port]), len([port for port in ports if port == origin_port])


def run_reset(ats: ATS, services: ServiceFactory, name: str, after_connect=None) -> bool:
    """On a new h2c connection, reset a bulk stream whilst ATS's socket is full, drain it, then fetch a small response.

    Under write_msg_more the last hand-off before the reset leaves a corked tail that only the WRITE_DRAINED push sends. A stream
    that runs dry first lets the cork timer push instead, leaving the intent at push; Return whether it was more at the stall.

    :param ats: Proxy serving the drip origin.
    :param services: Client factory.
    :param name: Client process name.
    :param after_connect: Called once ATS has accepted the connection, before the first request.
    """
    connected_file, stall_file, go_file = (ats.run_directory / f"{name}-{step}" for step in ("connected", "stall", "go"))
    # Each call is a new session, and the others are idle: The lines after this are its own.
    seen = len(debug_lines(ats, INTENT.pattern))
    client = services.process(
        name,
        [
            sys.executable,
            H2_DIRECTORY / "cork_client.py",
            str(ats.http_port),
            "--window",
            str(4 * BULK),
            "--path",
            f"/drip?first={BULK}&rest=0&lead=0&hold=0",
            "--path",
            "/drip?first=100&rest=0&lead=0&hold=0",
            "--reset-after-bytes",
            str(RESET_AFTER),
            "--stall-file",
            str(stall_file),
            "--wait-file",
            str(go_file),
            "--connect-wait-file",
            str(connected_file),
        ],
    )
    client.start()
    client.wait_for_output("CONNECTED", timeout=30)
    if after_connect is not None:
        after_connect()
    nodata = metric(ats, "proxy.process.net.calls_to_write_nodata")
    connected_file.touch()
    client.wait_for_output("STALLED", timeout=30)
    deadline = time.monotonic() + 10
    while metric(ats, "proxy.process.net.calls_to_write_nodata") <= nodata:
        assert time.monotonic() < deadline, "the stalled client never blocked a write"
        time.sleep(0.05)
    time.sleep(SETTLE_S)
    intents = [INTENT.search(line).group(1) for line in debug_lines(ats, INTENT.pattern)[seen:]]
    more = bool(intents) and intents[-1] == "1"
    drained = len(debug_lines(ats, DRAINED_PUSH))
    stall_file.touch()
    client.wait_for_output("WAITING", timeout=30)
    if more:
        # The session's intent turns to push once the buffer drains, whether or not the connection corks.
        wait_for_debug_lines(ats, DRAINED_PUSH, drained + 1)
    go_file.touch()
    result = client.wait(timeout=60)
    assert result.returncode == 0, result.output
    assert "received_2=100" in result.stdout, result.output
    return more


def test_write_msg_more_reload_h2c(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """h2c: Flip proxy.config.net.write_msg_more 0, 1, 0; Only a connection opened under 1 pushes a corked tail.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    port = services.allocate_port()
    origin = services.process("origin", [sys.executable, H2_DIRECTORY / "drip_origin.py", str(port)], ready_port=port)
    ats = ats_factory.create("ts", enable_cache=False)
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2",
            NET_RECORD: 0,
            "proxy.config.http2.cork.timeout": CORK_TIMEOUT_MS,
            # The client answers each DATA frame that follows its reset with RST_STREAM.
            "proxy.config.http2.max_rst_stream_frames_per_minute": -1,
            **debug_records("net_write_more"),
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{port}/")
    origin.start()
    ats.start()

    # A connection opened under 0, kept across the flip to 1, never corks, though its origin connections latch 1.
    run_reset(ats, services, "kept", lambda: set_record(ats, 1, NET_RECORD))
    inbound, outbound = latched(ats, port)
    assert inbound == 0 and outbound > 0, (inbound, outbound)
    assert not debug_lines(ats, f"{TAIL_PUSH}|{QUEUED_PUSH}"), "the connection opened under 0 pushed a corked tail"

    # A new connection under 1 corks, so the WRITE_DRAINED push sends its tail with TCP_CORK; Retry if a dry stream pushed first.
    for attempt in range(NEW_ATTEMPTS):
        tails = len(debug_lines(ats, TAIL_PUSH))
        if run_reset(ats, services, f"new-1-{attempt}"):
            break
    else:
        pytest.fail("each stream ran dry before its stall, so the cork timer pushed before WRITE_DRAINED could")
    assert latched(ats, port)[0] == attempt + 1, "a connection opened under 1 did not latch the record"
    assert len(debug_lines(ats, TAIL_PUSH)) > tails, "the connection opened under 1 left its tail corked"

    # Back to 0: Neither a new connection nor its origin connections latch.
    set_record(ats, 0, NET_RECORD)
    before = latched(ats, port)
    pushes = len(debug_lines(ats, f"{TAIL_PUSH}|{QUEUED_PUSH}"))
    run_reset(ats, services, "new-0")
    assert latched(ats, port) == before, "a connection opened under 0 latched the record"
    assert len(debug_lines(ats, f"{TAIL_PUSH}|{QUEUED_PUSH}")) == pushes, "a connection opened under 0 pushed a corked tail"
