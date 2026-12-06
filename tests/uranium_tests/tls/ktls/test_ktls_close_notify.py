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
"""kTLS close: ATS ends kernel-TLS connections with a close_notify control record, not a ragged EOF, and holds a closed socket
until the kernel has sent its records."""

import json
import re
import sys
import time
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, OriginServer, ProcessService, ServiceFactory, debug_lines, wait_for_debug_lines
from uranium_tests.tls.ktls.ktls_helpers import (
    DEBUG_RECORDS,
    HOST,
    LINUX_KTLS,
    add_objects,
    assert_clean,
    close_counters,
    metric,
    sha256_of,
    skip_without_ktls,
    tls_library_is,
    wait_for_ktls_metric,
)

pytestmark = LINUX_KTLS

RECORD_CLIENT = Path(__file__).with_name("tls_record_client.py")
HALF_CLOSE_CLIENT = Path(__file__).with_name("h2_half_close_client.py")
CLOSE_CLIENT = Path(__file__).with_name("tls_close_client.py")
H2_CLOSE_CLIENT = Path(__file__).with_name("h2_close_client.py")
SMALL = 100
LARGE = 1024 * 1024 + 123
MEDIUM = 100000


def start_ats(ats_factory: ATSFactory, origin: OriginServer, records: dict[str, object]) -> ATS:
    """Start a BoringSSL ATS with kTLS on in front of @a origin.

    :param ats_factory: Proxy factory.
    :param origin: A configured origin, not yet started.
    :param records: Extra records.
    """
    ats = ats_factory.create("ts", enable_tls=True)
    if not tls_library_is(ats, "BoringSSL"):
        pytest.skip("ATS-managed kTLS needs a BoringSSL build")
    ats.add_default_ssl_files()
    ats.records.update({"proxy.config.ssl.ktls.enabled": 1, **DEBUG_RECORDS, **records})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    skip_without_ktls(ats)
    return ats


def record_report(services: ServiceFactory, ats: ATS, name: str, *args: str) -> dict:
    """Run tls_record_client.py; return its report.

    :param services: Client factory.
    :param ats: A started Traffic Server.
    :param name: Unique process name.
    :param args: Path and client options.
    """
    result = services.process(name, [sys.executable, RECORD_CLIENT, str(ats.https_port), *args]).run(timeout=60)
    assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
    return json.loads(result.stdout.strip().splitlines()[-1])


def summary(report: dict) -> dict:
    """@a report without its record list, for failure messages."""
    return {key: value for key, value in report.items() if key != "records"}


@pytest.mark.parametrize("length", (SMALL, LARGE))
def test_ktls_close_notify(ats_factory: ATSFactory, services: ServiceFactory, length: int) -> None:
    """H1 Connection: close ends with one close_notify after the whole body, and nothing after it.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param length: Body length.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/obj": length})
    ats = start_ats(ats_factory, origin, {})
    for attempt in ("origin", "cache"):
        report = record_report(services, ats, f"client-{attempt}", "/obj", "--close")
        assert report["body_len"] == length, f"{attempt}: {summary(report)} {close_counters(ats)}"
        assert report["sha256"] == sha256_of(length), f"{attempt}: body corrupted; {summary(report)}"
        assert report["ended"] == "close_notify", f"{attempt}: {summary(report)} {close_counters(ats)}"
        assert report["after_close_notify"] == 0, f"{attempt}: bytes after close_notify: {summary(report)}"
    assert metric(ats, "tx_switched") == 2
    assert metric(ats, "close_notify_sent") == 2, close_counters(ats)
    assert_clean(ats)


def test_ktls_close_notify_half_close(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A POST with Connection: close half-closes: close_notify goes out with the response, through do_io_shutdown, and the close
    that follows at the half-close timeout sends no second one.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    origin = services.origin("origin")
    origin.add_response(
        {"headers": f"POST /post HTTP/1.1\r\nHost: {HOST}\r\n\r\n", "body": "p" * SMALL},
        {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {MEDIUM}\r\n\r\n", "body": "r" * MEDIUM},
    )
    # The half-closed session waits this long for the client to close, then closes.
    timeout_s = 3
    ats = start_ats(ats_factory, origin, {"proxy.config.http.keep_alive_no_activity_timeout_in": timeout_s})
    # The client keeps its side open past ATS's timeout, so do_io_close runs with close_notify already sent.
    report = record_report(
        services, ats, "post-client", "/post", "--close", "--post", str(SMALL), "--after-wait", str(3 * timeout_s)
    )
    assert report["status"] == "HTTP/1.1 200 OK" and report["body_len"] == MEDIUM, f"{summary(report)} {close_counters(ats)}"
    assert report["ended"] == "close_notify", f"{summary(report)} {close_counters(ats)}"
    # Sent with the response, not at the timeout.
    assert report["close_notify_ms"] < timeout_s * 1000 / 2, summary(report)
    assert report["after_close_notify"] == 0, f"bytes after close_notify: {summary(report)}"
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "close_notify_sent") == 1, close_counters(ats)
    assert_clean(ats)


def test_ktls_peer_fin_first(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A client that sends its request and then a FIN at once gets no close_notify, which it could answer only with a reset, and
    the connection closes cleanly.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/obj": MEDIUM})
    ats = start_ats(ats_factory, origin, {})
    # Pause first, so the switch is live: a FIN that arrives with the client's Finished fails TCP_ULP with ENOTCONN.
    result = services.process(
        "fin-client", [sys.executable, CLOSE_CLIENT, str(ats.https_port), "--pause", "0.5", "--request", "/obj", "--end", "fin"]
    ).run(timeout=30)
    assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
    report = json.loads(result.stdout.strip().splitlines()[-1])
    assert report["ended"] in ("eof", "reset") and report["seconds"] < 5, f"{report} {close_counters(ats)}"
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "close_notify_sent") == 0, f"{report} {close_counters(ats)}"
    assert_clean(ats)


def test_ktls_peer_half_close_h2_bulk(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A client that sends its FIN during an HTTP/2 bulk transfer and reads on to EOF receives every byte ATS's kernel accepted:
    no close_notify pushes the open record on that path, so the close must.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    length = 16 * 1024 * 1024
    origin = services.origin("origin")
    add_objects(origin, {"/bulk": length})
    ats = start_ats(ats_factory, origin, {})
    if not metric(ats, "cap.cmsg_flush"):
        pytest.skip("the kernel cannot close a record with a zero-length cmsg, so no pass ends with one open")
    result = services.process(
        "half-close-client", [sys.executable, HALF_CLOSE_CLIENT, str(ats.https_port), "/bulk", "--fin-after", str(1024 * 1024)]
    ).run(timeout=60)
    assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
    report = json.loads(result.stdout.strip().splitlines()[-1])
    assert report["fin_sent"], report
    # A FIN first: ATS closes without close_notify, and every record that arrived is whole.
    assert report["ended"] == "eof", report
    assert report["partial_record_bytes"] == 0, report
    assert report["sha256"] == sha256_of(report["body_len"]), f"body is not a prefix of the object: {report}"
    sent = [
        int(n) for n in re.findall(r"kTLS close fd=\d+: (\d+) plaintext bytes sent", "\n".join(debug_lines(ats, "kTLS close fd=")))
    ]
    assert len(sent) == 1, sent
    # The tail of an open record lost at close would leave the client short.
    assert report["plaintext"] == sent[0], f"{report} ats_sent={sent[0]} {close_counters(ats)}"
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "close_notify_sent") == 0, close_counters(ats)
    assert_clean(ats)


def test_ktls_close_notify_h2_idle(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """An H2 session closed by its inactivity timeout ends with close_notify; ATS sends no GOAWAY on that path.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/obj": MEDIUM})
    ats = start_ats(ats_factory, origin, {"proxy.config.http2.no_activity_timeout_in": 1})
    result = services.process("h2-client", [sys.executable, H2_CLOSE_CLIENT, str(ats.https_port), "/obj"]).run(timeout=30)
    assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
    assert f"received={MEDIUM} " in result.stdout, f"{result.output}\n{close_counters(ats)}"
    assert "ended=close_notify" in result.stdout, f"{result.output}\n{close_counters(ats)}"
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "close_notify_sent") == 1, close_counters(ats)
    assert_clean(ats)


SLOW_LENGTH = 4 * 1024 * 1024
# Small enough for ATS's send buffer, so ATS finishes and closes while a stalled reader holds it queued.
STALL_LENGTH = 32 * 1024
# A small send buffer, so a response ends with records still queued in the kernel.
SEND_BUFFER = 65536
CLOSE_DRAIN_TIMEOUT = "proxy.config.ssl.ktls.close_drain_timeout"
OPEN_CONNECTIONS = "proxy.process.net.connections_currently_open"
# CloseDrainer.h: the tick, and the longest interval between checks of a socket without progress.
DRAIN_TICK_MS = 5
DRAIN_MAX_INTERVAL_MS = 100
# CloseDrainer.h DRAIN_SHARE_DIVISOR: the drainers' share of proxy.config.net.connections_throttle.
DRAIN_SHARE_DIVISOR = 4
HELD = r"kTLS close drainer: fd=(\d+) held:"
DEBUG_TIME = re.compile(r"^\[\w{3} [ \d]\d (\d\d):(\d\d):(\d\d)\.(\d{3})\]")


def closed(end: str) -> str:
    """The drainer's close line for @a end, capturing the fd."""
    return rf"kTLS close drainer: fd=(\d+) closed: {end}"


def debug_time(line: str) -> float:
    """Seconds since midnight of a debug line's timestamp.

    :param line: A traffic.out debug line.
    """
    match = DEBUG_TIME.match(line)
    assert match, line
    hours, minutes, seconds, millis = (int(part) for part in match.groups())
    return hours * 3600 + minutes * 60 + seconds + millis / 1000


def start_drain_ats(ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, object]) -> ATS:
    """Start ATS for responses that end with records still queued in the kernel.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param records: Extra records.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/obj": SLOW_LENGTH, "/stall": STALL_LENGTH})
    return start_ats(ats_factory, origin, {"proxy.config.net.sock_send_buffer_size_in": SEND_BUFFER, **records})


def run_slow_reader(services: ServiceFactory, ats: ATS, name: str, path: str = "/obj", rate: int = 2000000) -> dict:
    """Fetch @a path with Connection: close through a small receive buffer at @a rate bytes a second; return the client's
    report, asserting an intact body and close_notify.

    :param services: Client factory.
    :param ats: A started Traffic Server.
    :param name: Process name.
    :param path: /obj or /stall.
    :param rate: Read rate in bytes a second.
    """
    report = record_report(services, ats, name, path, "--close", "--rcvbuf", "16384", "--rate", str(rate))
    length = SLOW_LENGTH if path == "/obj" else STALL_LENGTH
    assert report["body_len"] == length and report["sha256"] == sha256_of(length), f"{summary(report)} {close_counters(ats)}"
    assert report["ended"] == "close_notify", f"{summary(report)} {close_counters(ats)}"
    assert report["after_close_notify"] == 0, f"bytes after close_notify: {summary(report)}"
    return report


def start_stalled_reader(services: ServiceFactory, ats: ATS, name: str, stall: float, reset: bool = False) -> ProcessService:
    """Start a client that sends a Connection: close request for /stall and reads nothing.

    :param services: Client factory.
    :param ats: A started Traffic Server.
    :param name: Process name.
    :param stall: Seconds to read nothing before exiting.
    :param reset: End with a reset.
    """
    arguments = [sys.executable, RECORD_CLIENT, str(ats.https_port), "/stall", "--close", "--rcvbuf", "4096", "--stall", str(stall)]
    process = services.process(name, [*arguments, "--reset"] if reset else arguments)
    process.start()
    process.wait_for_output("stalled", timeout=10)
    return process


def test_ktls_close_drain_slow_reader(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A slow reader of a Connection: close response gets the whole body and close_notify: the close drainer held the socket
    until TCP had it all acknowledged.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drain_ats(ats_factory, services, {})
    run_slow_reader(services, ats, "slow-client")
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "close_drain_deferred") == 1, close_counters(ats)
    assert metric(ats, "close_notify_sent") == 1, close_counters(ats)
    # Released once acknowledged, not at the deadline.
    wait_for_debug_lines(ats, closed("drained"), 1, timeout=5)
    wait_for_ktls_metric(ats, "close_drain_held", lambda value: value == 0)
    assert metric(ats, "close_drain_timeout_unsent") == 0, close_counters(ats)
    assert metric(ats, "close_drain_timeout_unacked") == 0, close_counters(ats)
    assert_clean(ats)


def test_ktls_close_drain_counts_toward_throttle(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A held socket stays in proxy.process.net.connections_currently_open, which the connection throttle reads, until the
    drainer closes it.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    # Origin connections close after each response, so only client connections stay open.
    ats = start_drain_ats(ats_factory, services, {CLOSE_DRAIN_TIMEOUT: 10000, "proxy.config.http.keep_alive_enabled_out": 0})
    baseline = metric(ats, OPEN_CONNECTIONS)
    stalled = start_stalled_reader(services, ats, "stalled-client", 30)
    wait_for_ktls_metric(ats, "close_drain_held", lambda value: value == 1)
    # ATS closed the connection, but its socket is still held and counted.
    assert metric(ats, OPEN_CONNECTIONS) == baseline + 1, close_counters(ats)
    stalled.stop()
    wait_for_ktls_metric(ats, "close_drain_held", lambda value: value == 0)
    wait_for_ktls_metric(ats, OPEN_CONNECTIONS, lambda value: value == baseline)


def test_ktls_close_drain_disabled(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """close_drain_timeout 0 holds nothing: the socket closes at once, uncounted.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drain_ats(ats_factory, services, {CLOSE_DRAIN_TIMEOUT: 0})
    record_report(services, ats, "slow-client", "/obj", "--close", "--rcvbuf", "16384", "--rate", "2000000")
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "close_drain_deferred") == 0, close_counters(ats)
    assert not debug_lines(ats, HELD)


def test_ktls_close_drain_overflow_evicts_oldest(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """With room for one held socket, a stalled reader's is evicted for a newly closed one, which still gets its whole body and
    close_notify.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    throttle, threads = DRAIN_SHARE_DIVISOR, 1
    ats = start_drain_ats(
        ats_factory,
        services,
        {
            "proxy.config.net.connections_throttle": throttle,
            "proxy.config.exec_thread.autoconfig.enabled": 0,
            "proxy.config.exec_thread.limit": threads,
            "proxy.config.http.keep_alive_enabled_out": 0,
            CLOSE_DRAIN_TIMEOUT: 10000,
        },
    )
    limit = max(1, throttle // DRAIN_SHARE_DIVISOR // threads)
    stalled = start_stalled_reader(services, ats, "stalled-client", 30)
    wait_for_ktls_metric(ats, "close_drain_held", lambda value: value == 1)
    lines = wait_for_debug_lines(ats, r"kTLS close drainer holds up to \d+ sockets on this thread", 1)
    assert lines[0].endswith(f"holds up to {limit} sockets on this thread"), lines

    # Read slowly, so its socket is still held when the eviction is checked.
    innocent = services.process(
        "innocent-client",
        [sys.executable, RECORD_CLIENT, str(ats.https_port), "/stall", "--close", "--rcvbuf", "16384", "--rate", "32768"],
    )
    innocent.start()
    wait_for_debug_lines(ats, r"kTLS close drainer: fd=\d+ closed: evicted for fd=\d+", 1, timeout=10)
    assert metric(ats, "close_drain_held") == limit, close_counters(ats)
    result = innocent.wait(timeout=30)
    assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
    report = json.loads(result.stdout.strip().splitlines()[-1])
    assert report["body_len"] == STALL_LENGTH and report["sha256"] == sha256_of(STALL_LENGTH), summary(report)
    assert report["ended"] == "close_notify", f"{summary(report)} {close_counters(ats)}"
    stalled.stop()
    wait_for_ktls_metric(ats, "close_drain_held", lambda value: value == 0)
    assert metric(ats, "close_drain_deferred") == 2, close_counters(ats)
    assert metric(ats, "close_drain_overflow") == 1, close_counters(ats)
    assert metric(ats, "close_drain_timeout_unsent") == 0, close_counters(ats)
    assert metric(ats, "close_drain_timeout_unacked") == 0, close_counters(ats)


def test_ktls_close_drain_reset_released(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A held socket whose peer resets is released at its next stalled check, long before close_drain_timeout: its queued bytes
    stay counted after the reset, so the check reads TCP_INFO.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drain_ats(ats_factory, services, {CLOSE_DRAIN_TIMEOUT: 10000})
    stalled = start_stalled_reader(services, ats, "reset-client", 2, reset=True)
    wait_for_ktls_metric(ats, "close_drain_held", lambda value: value == 1)
    result = stalled.wait(timeout=30)
    assert result.returncode == 0, result.output
    # Within a backed-off interval of the reset.
    wait_for_debug_lines(ats, closed("peer gone"), 1, timeout=3)
    wait_for_ktls_metric(ats, "close_drain_held", lambda value: value == 0)
    assert not debug_lines(ats, closed("drained")), close_counters(ats)
    assert metric(ats, "close_drain_timeout_unsent") == 0, close_counters(ats)
    assert metric(ats, "close_drain_timeout_unacked") == 0, close_counters(ats)


def test_ktls_close_drain_timeout_tcp_full(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A reader that stalls with TCP full is closed by the inactivity timeout, and the drainer gives up at close_drain_timeout,
    to within a check.

    close_notify is sent at once if it fits in what the send buffer has left, else it would block and the drainer retries it;
    which happens depends on the kernel's send-buffer accounting, so either is accepted.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    timeout_ms = 1000
    ats = start_drain_ats(
        ats_factory,
        services,
        {
            "proxy.config.http.transaction_no_activity_timeout_in": 2,
            CLOSE_DRAIN_TIMEOUT: timeout_ms,
        },
    )
    stalled = services.process(
        "full-client", [sys.executable, RECORD_CLIENT, str(ats.https_port), "/obj", "--close", "--rcvbuf", "4096", "--stall", "15"]
    )
    stalled.start()
    # TCP is full: the bytes left at the deadline are unsent.
    wait_for_ktls_metric(ats, "close_drain_timeout_unsent", lambda value: value == 1, timeout=15)
    held = wait_for_debug_lines(ats, HELD, 1)
    ended = wait_for_debug_lines(ats, closed("timeout, unsent"), 1)
    fd = re.search(HELD, held[0]).group(1)
    assert re.search(closed("timeout, unsent"), ended[0]).group(1) == fd, (held, ended)
    elapsed_ms = (debug_time(ended[0]) - debug_time(held[0])) % 86400 * 1000
    assert timeout_ms <= elapsed_ms <= timeout_ms + DRAIN_MAX_INTERVAL_MS + DRAIN_TICK_MS, (held, ended)
    assert metric(ats, "close_notify_eagain") + metric(ats, "close_notify_sent") == 1, close_counters(ats)
    assert metric(ats, "close_with_queue") == 1, close_counters(ats)
    assert metric(ats, "close_drain_deferred") == 1, close_counters(ats)
    assert metric(ats, "close_drain_overflow") == 0, close_counters(ats)
    wait_for_ktls_metric(ats, "close_drain_held", lambda value: value == 0)
    stalled.stop()


def test_ktls_close_drain_timeout_reload(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A live close_drain_timeout change reloads the SSL configuration: at 0 the drainer holds nothing.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drain_ats(ats_factory, services, {CLOSE_DRAIN_TIMEOUT: 10000})
    run_slow_reader(services, ats, "slow-client-before")
    assert metric(ats, "close_drain_deferred") == 1, close_counters(ats)

    result = ats.traffic_ctl("config", "set", CLOSE_DRAIN_TIMEOUT, "0")
    assert result.returncode == 0, result.output
    # The record triggers an SSL configuration reload; once applied, a close defers nothing.
    deadline = time.monotonic() + 30
    attempt = 0
    while True:
        deferred = metric(ats, "close_drain_deferred")
        attempt += 1
        run_slow_reader(services, ats, f"slow-client-after-{attempt}")
        if metric(ats, "close_drain_deferred") == deferred:
            break
        assert time.monotonic() < deadline, f"close_drain_timeout 0 was never applied: {close_counters(ats)}"
    assert metric(ats, "close_drain_timeout_unsent") == 0, close_counters(ats)
    assert metric(ats, "close_drain_timeout_unacked") == 0, close_counters(ats)


def test_ktls_close_drain_sequential(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """On one net thread, a drainer that emptied and stopped its tick starts it again for the next socket.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drain_ats(
        ats_factory,
        services,
        {
            "proxy.config.exec_thread.autoconfig.enabled": 0,
            "proxy.config.exec_thread.limit": 1,
            CLOSE_DRAIN_TIMEOUT: 10000,
        },
    )
    for count in (1, 2):
        run_slow_reader(services, ats, f"slow-client-{count}")
        wait_for_debug_lines(ats, closed("drained"), count, timeout=5)
        wait_for_ktls_metric(ats, "close_drain_held", lambda value: value == 0)
        assert metric(ats, "close_drain_deferred") == count, close_counters(ats)
    assert metric(ats, "close_drain_timeout_unsent") == 0, close_counters(ats)
    assert metric(ats, "close_drain_timeout_unacked") == 0, close_counters(ats)
    assert_clean(ats)
