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
"""proxy.config.ssl.server.write_msg_more: inbound TLS connections cork all but the last record of each write pass.

Debug lines are the oracle: net_write_more logs "cork BIO" once per connection that corks, and v_ssl logs every SSL_write as
"l=<length> left=<bytes left in the pass> retry=<0|1> more=<0|1>". HTTP/2's write intent, logged by net_write_more as
"intent event=<flush event> more=<0|1>", corks a pass's last record too while more data is ready. Debug builds log
"unsent tail" for a sub-MSS remainder that TCP still holds, with none in flight, 50 ms after a pass or push without write intent.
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
    ProceduralContext,
    ServiceFactory,
    debug_lines,
    debug_records,
    offset_body,
    record_default,
    record_range,
    wait_for_debug_lines,
)
from uranium_tests.tls.msg_more_common import configure_ats, configure_origin
from uranium_tests.tls.openssl_ktls import kernel_has_ulp, libssl_has_ktls, openssl_release, ss_sees_ulp, tx_conf

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="MSG_MORE is Linux-only")

RECORD = "proxy.config.ssl.server.write_msg_more"
HOST = "cork.example"
MAX_PLAINTEXT = 16384  # SSL3_RT_MAX_PLAIN_LENGTH
DYNAMIC_THRESHOLD = 1000000  # SSL_DEF_TLS_RECORD_BYTE_THRESHOLD: dynamic sizing writes packet-sized records below it.
LARGE = DYNAMIC_THRESHOLD + 4 * MAX_PLAINTEXT + 123  # Full records past the dynamic threshold, ending in a short one.
SMALL = 100  # One record; one DATA frame under the by-reference minimum payload.
MIN_PAYLOAD = r"by-reference pin cap=\d+ .* min_payload=\d+"
PACKET_RECORD = 1300  # SSL_DEF_TLS_RECORD_SIZE: a max_record_size up to it gives packet-sized records.
SLOW = 4 * 1024 * 1024  # Read slowly through a small receive buffer, so writes hit WANT_WRITE.
SNDBUF = 65536  # proxy.config.net.sock_send_buffer_size_in: no send buffer autotuning to absorb the slow response
SLOW_CLIENT = Path(__file__).with_name("slow_h2_client.py")
RECORD_CLIENT = Path(__file__).with_name("tls_record_log_client.py")
STALL_S = 1.0  # A stall guard on body time; test_tls_write_msg_more_no_held_tail is the timing oracle.
FETCHES = 10  # Back-to-back fetches on one connection.
PROBE_MS = 200  # TCP_RTO_MIN: the least a corked tail that nothing pushes waits for the probe timer.
CORK_BIO = r"cork BIO fd=\d+"
UNSENT_TAIL = "unsent tail"
WRITE_LINE = re.compile(r"\bl=(\d+) left=(\d+) retry=([01]) more=([01])")
INTENT = re.compile(r"intent event=(\w+) more=([01])")
# Set so the HTTP/2 write size threshold is known.
WRITE_BLOCK = 262144
WRITE_FRACTION = 0.5
SIZE_THRESHOLD = int(WRITE_BLOCK * WRITE_FRACTION)
WATER_MARK = "proxy.config.http2.default_buffer_water_mark"
LOW_WATER_MARK = 1024  # The range minimum: every DATA frame after the first finds the write buffer at high water.


def fetch(curl: Curl, ats: ATS, path: str, length: int, protocol: str = "--http1.1") -> float:
    """GET path over TCP TLS on a new connection, check the body and return its body time in seconds."""
    result = curl.run(
        f"--insecure --silent --max-time 10 {protocol} -w '\\n%{{time_pretransfer}} %{{time_total}}' "
        f"-H 'Host: {HOST}' https://127.0.0.1:{ats.https_port}{path}"
    )
    assert result.returncode == 0, result.output
    body, _, timing = result.stdout.rpartition("\n")
    pretransfer, total = (float(t) for t in timing.split())
    assert len(body) == length, f"{path}: {len(body)} of {length} bytes"
    assert body == offset_body(length), f"{path}: body corrupted"
    return total - pretransfer


def metric(ats: ATS, name: str) -> int:
    result = ats.traffic_ctl("metric", "get", name)
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


MSG_MORE_CASES = ((1, -1), (1, 0), (1, 4096), (0, 0))  # (write_msg_more, max_record_size)
# proxy.config.http2.write_data_by_reference matters to HTTP/2 only; under userspace TLS 2 copies, as 0 does.
TRANSFER_CASES = (
    [("--http1.1", *case, 0) for case in MSG_MORE_CASES]
    + [("--http2", *case, ref) for ref in (0, 1) for case in MSG_MORE_CASES]
    + [("--http2", 1, 0, 2)]
)


@pytest.mark.parametrize(("protocol", "write_msg_more", "max_record_size", "by_reference"), TRANSFER_CASES)
def test_tls_write_msg_more(
    ats_factory: ATSFactory,
    services: ServiceFactory,
    curl: Curl,
    protocol: str,
    write_msg_more: int,
    max_record_size: int,
    by_reference: int,
) -> None:
    """Multi-record, single-record and slowly read responses arrive intact, from origin and then from cache.

    max_record_size -1 is dynamic sizing, 0 full records and 4096 a fixed size above a packet.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param protocol: curl protocol flag.
    :param write_msg_more: proxy.config.ssl.server.write_msg_more.
    :param max_record_size: proxy.config.ssl.max_record_size.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    """
    objects = {"/large": LARGE, "/small": SMALL, "/slow": SLOW}
    origin = configure_origin(services, objects, HOST)
    ats = configure_ats(
        ats_factory,
        origin,
        {
            RECORD: write_msg_more,
            "proxy.config.net.sock_send_buffer_size_in": SNDBUF,
            "proxy.config.ssl.max_record_size": max_record_size,
            "proxy.config.http2.write_data_by_reference": by_reference,
            **debug_records("v_ssl|net_write_more|http2_cs"),
        },
    )
    origin.start()
    ats.start()
    connections = 0
    for path, length in objects.items():
        nodata = metric(ats, "proxy.process.net.calls_to_write_nodata")
        writes_before = len(debug_lines(ats, WRITE_LINE.pattern))
        for attempt in ("origin", "cache"):
            connections += 1
            if path == "/slow":
                # A small SO_RCVBUF and a fixed SO_SNDBUF make TCP push back whatever the congestion control or tcp_wmem:
                # curl --limit-rate throttles HTTP/2 through flow control, and loopback buffers can absorb a whole body.
                result = services.process(
                    f"slow-{attempt}",
                    [
                        sys.executable,
                        SLOW_CLIENT,
                        str(ats.https_port),
                        path,
                        "--length",
                        str(length),
                        "--sha256",
                        hashlib.sha256(offset_body(length).encode()).hexdigest(),
                        *(("--http1.1",) if protocol == "--http1.1" else ()),
                    ],
                ).run(timeout=60)
                assert result.returncode == 0, result.output
                continue
            body_s = fetch(curl, ats, path, length, protocol)
            assert body_s < STALL_S, f"{path} ({attempt}): body took {body_s:.3f} s"
        if path == "/slow":
            # A write that found the socket full: the next pass retries it, which corking must not re-split.
            assert metric(ats, "proxy.process.net.calls_to_write_nodata") > nodata, "the slow reader never blocked a write"
            writes = [WRITE_LINE.search(line) for line in debug_lines(ats, WRITE_LINE.pattern)[writes_before:]]
            retries = [i for i, write in enumerate(writes) if i > 0 and write.group(3) == "1"]
            assert retries, "no SSL_write was retried"
            resized = [
                (writes[i - 1].group(0), writes[i].group(0)) for i in retries if writes[i].group(1) != writes[i - 1].group(1)
            ]
            assert not resized, resized[:5]
    assert len(debug_lines(ats, CORK_BIO)) == (connections if write_msg_more else 0)
    expected = 0
    # Mode 2 copies over userspace TLS.
    if protocol == "--http2" and by_reference == 1:
        # A body under the by-reference minimum payload, which each session logs, is copied: its two sessions do not count.
        minimum = int(re.search(r"min_payload=(\d+)", wait_for_debug_lines(ats, MIN_PAYLOAD, 1)[-1]).group(1))
        expected = sum(2 for length in objects.values() if length >= minimum)
    sessions = metric(ats, "proxy.process.http2.data_by_reference_sessions")
    assert sessions == expected, f"{sessions} by-reference sessions, expected {expected} of {connections}"


@pytest.mark.parametrize("protocol", ("--http1.1", "--http2"))
def test_tls_write_msg_more_no_held_tail(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, protocol: str) -> None:
    """Multi-record fetches back to back on one connection take no longer corked than uncorked.

    Each request follows the whole previous response, so a last record left corked would wait for TCP's probe timer, at least
    PROBE_MS, on every fetch.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param protocol: curl protocol flag.
    """
    origin = configure_origin(services, {"/large": LARGE}, HOST)
    origin.start()
    totals = {}
    for write_msg_more in (0, 1):
        ats = configure_ats(
            ats_factory,
            origin,
            {RECORD: write_msg_more, "proxy.config.ssl.max_record_size": 0, **debug_records("net_write_more")},
            f"ts-more{write_msg_more}",
        )
        ats.start()
        fetch(curl, ats, "/large", LARGE, protocol)
        url = f"https://127.0.0.1:{ats.https_port}/large"
        result = curl.run(
            f"--insecure --silent --max-time 30 {protocol} -H 'Host: {HOST}' "
            "-w '%{num_connects} %{size_download} %{time_total}\\n' " + " ".join(f"-o /dev/null {url}" for _ in range(FETCHES))
        )
        assert result.returncode == 0, result.output
        transfers = [line.split() for line in result.stdout.split("\n") if line.strip()]
        assert len(transfers) == FETCHES, result.stdout
        assert sum(int(connects) for connects, _, _ in transfers) <= 1, f"the fetches did not share a connection: {transfers}"
        assert all(int(size) == LARGE for _, size, _ in transfers), transfers
        assert len(debug_lines(ats, CORK_BIO)) == 2 * write_msg_more
        totals[write_msg_more] = sum(float(total) for _, _, total in transfers)
        ats.stop()
    # A held tail on every fetch would add FETCHES x PROBE_MS; allow half of that for noise.
    assert totals[1] < totals[0] + FETCHES * PROBE_MS / 2000, totals


@pytest.mark.parametrize(
    ("write_msg_more", "max_record_size"),
    (
        pytest.param(0, 0, id="off"),
        pytest.param(1, 0, id="on"),
        pytest.param(1, PACKET_RECORD, id="on-packet-sized-records"),
    ),
)
def test_tls_write_msg_more_engages(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, write_msg_more: int, max_record_size: int
) -> None:
    """Every SSL_write of a pass but the last is corked, and the last carries one record, unless the record is 0 or records
    are packet-sized, which logs a warning.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Curl runner.
    :param write_msg_more: proxy.config.ssl.server.write_msg_more.
    :param max_record_size: proxy.config.ssl.max_record_size.
    """
    origin = configure_origin(services, {"/large": LARGE}, HOST)
    ats = configure_ats(
        ats_factory,
        origin,
        {
            RECORD: write_msg_more,
            "proxy.config.ssl.max_record_size": max_record_size,
            **debug_records("v_ssl|net_write_more"),
        },
    )
    origin.start()
    ats.start()
    # The cache hit has whole fragments to write, so its passes span several records.
    for _ in ("origin", "cache"):
        fetch(curl, ats, "/large", LARGE)

    writes = [WRITE_LINE.search(line) for line in debug_lines(ats, WRITE_LINE.pattern)]
    assert writes, "no SSL_write debug lines"
    corked = [w.group(0) for w in writes if w.group(4) == "1"]
    assert len(debug_lines(ats, CORK_BIO)) == (2 if write_msg_more else 0), "expected one cork BIO per connection under 1"
    # Start-up diagnostics may precede diags.log.
    diags = ats.diags_log.read_text(errors="replace") + ats.traffic_out.read_text(errors="replace")
    warning = f"{RECORD} has no effect while proxy.config.ssl.max_record_size is between 1 and {PACKET_RECORD}"
    assert (warning in diags) == (max_record_size == PACKET_RECORD), warning
    if write_msg_more and max_record_size == 0:
        assert corked, "no SSL_write was corked"
        # more=1 exactly where bytes of the pass are left after this write.
        wrong = [w.group(0) for w in writes if (w.group(4) == "1") != (int(w.group(1)) < int(w.group(2)))]
        assert not wrong, wrong[:10]
        # A pass's last SSL_write is cut so that its one final record pushes; a retry keeps its length.
        long_last = [w.group(0) for w in writes if w.group(4) == "0" and w.group(3) == "0" and int(w.group(1)) > MAX_PLAINTEXT]
        assert not long_last, long_last[:10]
        assert not debug_lines(ats, UNSENT_TAIL), debug_lines(ats, UNSENT_TAIL)
    else:
        assert not corked, corked[:10]


@pytest.mark.parametrize(
    ("water_mark", "hand_off"),
    (
        pytest.param(LOW_WATER_MARK, "HIGH_WATER", id="below-one-frame"),
        pytest.param(2 * SIZE_THRESHOLD, "FRAME_WRITTEN", id="above-size-threshold"),
    ),
)
def test_tls_write_msg_more_intent(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, water_mark: int, hand_off: str
) -> None:
    """HTTP/2 from cache: a hand-off with more to come corks the pass's last record too, and END_STREAM pushes the final one.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Curl runner.
    :param water_mark: proxy.config.http2.default_buffer_water_mark.
    :param hand_off: The flush event that first hands off with more to come: high water, or the write size threshold.
    """
    origin = configure_origin(services, {"/large": LARGE}, HOST)
    ats = configure_ats(
        ats_factory,
        origin,
        {
            RECORD: 1,
            "proxy.config.ssl.max_record_size": 0,
            "proxy.config.http2.write_buffer_block_size": WRITE_BLOCK,
            "proxy.config.http2.write_size_threshold": WRITE_FRACTION,
            WATER_MARK: water_mark,
            **debug_records("v_ssl|net_write_more"),
        },
    )
    origin.start()
    ats.start()
    low, high = record_range(ats, WATER_MARK)
    assert low <= water_mark <= high
    fetch(curl, ats, "/large", LARGE, "--http2")
    # The cache hit has the whole object ready, so every hand-off has more to come.
    writes_before = len(debug_lines(ats, WRITE_LINE.pattern))
    intents_before = len(debug_lines(ats, INTENT.pattern))
    fetch(curl, ats, "/large", LARGE, "--http2")

    changes = [INTENT.search(line).groups() for line in debug_lines(ats, INTENT.pattern)[intents_before:]]
    assert changes and changes[0] == (hand_off, "1"), changes
    # END_STREAM pushes.
    assert changes[-1] == ("FRAME_WRITTEN", "0"), changes
    writes = [WRITE_LINE.search(line) for line in debug_lines(ats, WRITE_LINE.pattern)[writes_before:]]
    # A pass's last SSL_write, corked: only write intent does that.
    intent_corked = [w.group(0) for w in writes if w.group(4) == "1" and w.group(1) == w.group(2)]
    assert intent_corked, "no pass ended corked"
    # The response's final record was written without MSG_MORE.
    assert writes[-1].group(4) == "0", writes[-1].group(0)
    assert not debug_lines(ats, UNSENT_TAIL), debug_lines(ats, UNSENT_TAIL)


def test_write_msg_more_default(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Unset, the record reads as its registered default and new connections follow it.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Curl runner.
    """
    origin = configure_origin(services, {"/small": SMALL}, HOST)
    ats = configure_ats(ats_factory, origin, debug_records("net_write_more"))
    origin.start()
    ats.start()
    default = record_default(ats, RECORD)
    result = ats.traffic_ctl("config", "get", RECORD)
    assert result.returncode == 0, result.output
    assert result.stdout.split()[-1] == default, result.output
    wait_for_debug_lines(ats, re.escape(f"{RECORD}={default} for new connections"), 1)
    fetch(curl, ats, "/small", SMALL)
    assert len(debug_lines(ats, CORK_BIO)) == int(default)


def test_tls_write_msg_more_uds(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """A TLS port on a Unix domain socket never corks; one on TCP does.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Curl runner; the socket is passed explicitly.
    """
    if curl.uses_uds:
        pytest.skip("sets its own Unix domain socket ports")
    origin = configure_origin(services, {"/large": LARGE}, HOST)
    ats = ats_factory.create("ts", enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port} {ats.https_port}:ssl {ats.uds_path}:ssl",
            RECORD: 1,
            **debug_records("net_write_more"),
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()

    fetch(curl, ats, "/large", LARGE)
    assert len(debug_lines(ats, CORK_BIO)) == 1, "the TCP TLS connection did not cork"
    result = curl.run(
        f"--insecure --silent --max-time 10 --http1.1 --unix-socket {ats.uds_path} -H 'Host: {HOST}' https://{HOST}/large"
    )
    assert result.returncode == 0, result.output
    assert result.stdout == offset_body(LARGE), f"/large over the Unix domain socket: {len(result.stdout)} of {LARGE} bytes"
    assert len(debug_lines(ats, CORK_BIO)) == 1, "the Unix domain socket TLS connection corked"


def test_tls_write_msg_more_ktls_library(
    procedural_context: ProceduralContext, ats_factory: ATSFactory, services: ServiceFactory, curl: Curl
) -> None:
    """Under OpenSSL with proxy.config.ssl.ktls.enabled, write_msg_more is ignored with a warning, as library kTLS needs the
    library's socket BIO; where this host runs kTLS, the kernel holds the connection's transmit keys.

    :param procedural_context: Runtime that locates traffic_server.
    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Curl runner.
    """
    library = ats_factory.tls_library()
    # BoringSSL and AWS-LC report "OpenSSL 1.1.1 (compatible; ...)" and have no SSL_OP_ENABLE_KTLS.
    release = openssl_release(library)
    if release is None or release < (3, 0):
        pytest.skip(f"needs OpenSSL 3 or later, ATS links {library!r}")
    origin = configure_origin(services, {"/large": LARGE}, HOST)
    ats = configure_ats(
        ats_factory,
        origin,
        {
            RECORD: 1,
            "proxy.config.ssl.ktls.enabled": 1,
            "proxy.config.ssl.max_record_size": 0,
            **debug_records("v_ssl|net_write_more"),
        },
    )
    # A system openssl.cnf can turn kTLS on for every SSL_CTX.
    ats.set_environment("OPENSSL_CONF", os.devnull)
    origin.start()
    ats.start()

    wait_for_debug_lines(ats, re.escape(f"{RECORD}=0 for new connections"), 1)
    warning = f"{RECORD} is ignored while proxy.config.ssl.ktls.enabled is set"
    # Start-up diagnostics may precede diags.log.
    diags = ats.diags_log.read_text(errors="replace") + ats.traffic_out.read_text(errors="replace")
    assert warning in diags, warning
    for _ in ("origin", "cache"):
        fetch(curl, ats, "/large", LARGE)
    assert debug_lines(ats, WRITE_LINE.pattern), "no SSL_write debug lines"
    assert not debug_lines(ats, CORK_BIO)
    assert not debug_lines(ats, r"\bmore=1\b")

    # Per-socket evidence on a held connection, where this host runs kTLS; TlsTxSw in /proc/net/tls_stat counts every
    # socket in the namespace.
    if not (libssl_has_ktls(procedural_context.runtime.ats_bin / "traffic_server") and kernel_has_ulp() and ss_sees_ulp()):
        return
    go_file = ats.run_directory / "go"
    held = services.process(
        "held",
        [sys.executable, RECORD_CLIENT, str(ats.https_port), "/large", "--host", HOST, "--wait-file", str(go_file)],
    )
    held.start()
    held.wait_for_output("WAITING", timeout=30)
    conf = tx_conf(ats.https_port)
    go_file.touch()
    result = held.wait(timeout=30)
    assert result.returncode == 0, result.output
    assert conf == ["sw"] or conf == ["hw"], f"kernel TLS transmit state of the held connection: {conf}"
