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
"""proxy.config.net.write_msg_more: Plaintext connections in both directions cork with MSG_MORE and stay intact.

Debug lines are the oracle: net_write_more logs "net.write_msg_more latched fd=<fd> peer_port=<port>" for each connection that
starts under 1, and how a held tail is pushed when HTTP/2's write intent turns to push. Debug builds also log "unsent tail" for
a sub-MSS remainder that TCP still holds, with none in flight, 10 ms after a pass or push without write intent.
"""

import hashlib
import os
import re
import sys
from pathlib import Path
import pytest
from tools.uranium.services import (
    ATS,
    ATSFactory,
    Curl,
    ServiceFactory,
    debug_lines,
    debug_records,
    record_default,
    record_range,
    wait_for_debug_lines,
)

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="MSG_MORE is Linux-only")

RECORD = "proxy.config.net.write_msg_more"
ORIGIN = Path(__file__).with_name("write_more_origin.py")
ORIGIN_SSL = Path(__file__).parents[2] / "tools" / "microserver" / "ssl"
LARGE = 1024 * 1024 + 123
SMALL = 100
UPLOAD = 2 * 1024 * 1024 + 7
STALL_S = 1.0  # A stall guard on body time; The debug lines prove the mechanism.
LATCHED = re.compile(r"net\.write_msg_more latched fd=\d+ peer_port=(\d+)")
PUSHES = "push corked tail|push left to queued pass"
# Client protocol and the origin it reaches: HTTP/1.1 to HTTP/1.1, h2c to HTTP/2 over TLS, h2c to HTTP/1.1.
EXCHANGES = (("--http1.1", "h1.example"), ("--http2-prior-knowledge", "h2.example"), ("--http2-prior-knowledge", "h1.example"))


def body_of(length: int) -> str:
    return "".join(f"{i:07x}\n" for i in range(0, length, 8))[:length]


def start(ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, object]) -> tuple[ATS, int, int]:
    """Start the HTTP/1.1 and HTTP/2 origin and ATS; Return ATS and the origin's two ports.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param records: Extra records.
    """
    h1_port, h2_port = services.allocate_port(), services.allocate_port()
    origin = services.process(
        "origin",
        [
            sys.executable,
            ORIGIN,
            "--h1-port",
            str(h1_port),
            "--h2-port",
            str(h2_port),
            "--cert",
            ORIGIN_SSL / "server.crt",
            "--key",
            ORIGIN_SSL / "server.pem",
        ],
    )
    origin.start()
    origin.wait_for_output("READY", timeout=10)
    ats = ats_factory.create("ts", enable_tls=True, enable_cache=False)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2;http",
            "proxy.config.ssl.client.alpn_protocols": "h2,http/1.1",
            "proxy.config.ssl.client.verify.server.policy": "PERMISSIVE",
            **debug_records("net_write_more"),
            **records,
        }
    )
    ats.remap_config.add_lines(
        (
            f"map http://h1.example/ http://127.0.0.1:{h1_port}/",
            f"map http://h2.example/ https://127.0.0.1:{h2_port}/",
        )
    )
    ats.start()
    return ats, h1_port, h2_port


def fetch(curl: Curl, arguments: str) -> tuple[str, float]:
    """Run curl, whose URL names ATS's TCP port; Return the body and the seconds from first byte to the end."""
    result = curl.run(f"--silent --max-time 10 -w '\\n%{{time_starttransfer}} %{{time_total}}' {arguments}")
    assert result.returncode == 0, result.output
    body, _, timing = result.stdout.rpartition("\n")
    first_byte, total = timing.split()
    return body, float(total) - float(first_byte)


def latched_ports(ats: ATS) -> list[int]:
    return [int(LATCHED.search(line).group(1)) for line in debug_lines(ats, LATCHED.pattern)]


@pytest.mark.parametrize("write_msg_more", (0, 1))
def test_net_write_msg_more(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, write_msg_more: int) -> None:
    """HTTP/1.1 and h2c GETs and POSTs, to an HTTP/1.1 origin and an HTTP/2 origin over TLS.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Curl runner; The URL names ATS's TCP port.
    :param write_msg_more: proxy.config.net.write_msg_more.
    """
    ats, h1_port, h2_port = start(ats_factory, services, {RECORD: write_msg_more})
    upload = ats.run_directory / "upload.bin"
    payload = os.urandom(UPLOAD)
    upload.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    base = f"http://127.0.0.1:{ats.http_port}"

    connections = 0
    for protocol, host in EXCHANGES:
        for length in (LARGE, SMALL):
            connections += 1
            body, body_s = fetch(curl, f"{protocol} -H 'Host: {host}' {base}/{length}")
            assert len(body) == length and body == body_of(length), f"{protocol} {host} /{length}: body corrupted"
            assert body_s < STALL_S, f"{protocol} {host} /{length}: body took {body_s:.3f} s"
        # The origin hashes what ATS sent it.
        connections += 1
        body, _ = fetch(curl, f"{protocol} -H 'Host: {host}' -H 'Expect:' --data-binary @{upload} {base}/upload")
        assert body == digest, f"{protocol} {host}: upload corrupted"
        if protocol == "--http1.1":
            # Only HTTP/2 sets a write intent, so HTTP/1.1 never pushes a held tail.
            assert not debug_lines(ats, PUSHES), debug_lines(ats, PUSHES)

    ports = latched_ports(ats)
    inbound = [port for port in ports if port not in (h1_port, h2_port)]
    if write_msg_more:
        # Every client connection, and the origin connections in both directions of the exchange: Plaintext to the HTTP/1.1
        # origin; Over TLS to the HTTP/2 origin, whose writes the TLS library makes, so it never corks.
        assert len(inbound) == connections, ports
        assert h1_port in ports and h2_port in ports, ports
    else:
        assert not ports, ports
        assert not debug_lines(ats, PUSHES), debug_lines(ats, PUSHES)
    assert not debug_lines(ats, "push corked tail failed")
    assert not debug_lines(ats, "unsent tail"), debug_lines(ats, "unsent tail")


def test_net_write_msg_more_default(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Unset, the record reads as its registered default and new connections follow it.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Curl runner.
    """
    ats, _, _ = start(ats_factory, services, {})
    default = record_default(ats, RECORD)
    result = ats.traffic_ctl("config", "get", RECORD)
    assert result.returncode == 0, result.output
    assert result.stdout.split()[-1] == default, result.output
    wait_for_debug_lines(ats, re.escape(f"{RECORD}={default} for new connections"), 1)
    body, _ = fetch(curl, f"--http1.1 -H 'Host: h1.example' http://127.0.0.1:{ats.http_port}/{SMALL}")
    assert body == body_of(SMALL)
    assert bool(latched_ports(ats)) == bool(int(default)), latched_ports(ats)


def test_net_write_msg_more_invalid(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """traffic_ctl config set rejects a value outside the registered range, leaving the record as it was.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    """
    ats, _, _ = start(ats_factory, services, {})
    low, high = record_range(ats, RECORD)
    default = record_default(ats, RECORD)
    for value in (low - 1, high + 1):
        # The RPC reports VALIDITY_CHECK_ERROR; traffic_ctl's exit status is not asserted.
        ats.traffic_ctl("config", "set", RECORD, str(value))
        # A value that passed would show at once, ahead of its update callback.
        result = ats.traffic_ctl("config", "get", RECORD)
        assert result.returncode == 0, result.output
        assert result.stdout.split()[-1] == default, result.output
