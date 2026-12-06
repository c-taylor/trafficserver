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
"""ATS-managed kTLS TX: connections switch to the kernel after the handshake, or fall back intact."""

import json
import re
import subprocess
import sys
import time
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, Curl, ServiceFactory, debug_lines, offset_body, wait_for_file_lines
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
    skip_without_test_fault,
    tls_library_is,
)

pytestmark = LINUX_KTLS

OBJECTS = {"/small": 100, "/large": 1024 * 1024 + 123, "/huge": 5 * 1024 * 1024}
FRAME = 16384  # RFC 9113 section 6.5.2: the initial SETTINGS_MAX_FRAME_SIZE, which curl keeps.
BY_REFERENCE = "proxy.config.http2.write_data_by_reference"
BY_REFERENCE_SESSIONS = "proxy.process.http2.data_by_reference_sessions"
MIN_SIZE = "proxy.config.http2.write_data_by_reference_min_size"
# Connections per fetch_all() whose body has DATA payloads of at least FRAME, the minimum set below; shorter ones are copied.
REFERENCING = 2 * sum(1 for length in OBJECTS.values() if length >= FRAME)
# Mode 2 writes DATA by reference once kTLS TX is live; HTTP/1.1 has no DATA frames, so only HTTP/2 runs it.
BY_REFERENCE_CASES = (*((protocol, mode) for protocol in ("--http1.1", "--http2") for mode in (0, 1)), ("--http2", 2))
H2_WATER_MARK = "proxy.config.http2.default_buffer_water_mark"
WATER_MARK = 32768  # Set by the tests that derive from it
CONFIG_UPDATE_MS = 20  # proxy.config.config_update_interval_ms: record callbacks, which carry a live change to the net threads
MODE_WAIT_S = 10  # The longest a live change may take to reach new transactions; HttpConfig reloads a second after it
H2_FETCH_CLIENT = Path(__file__).parents[2] / "h2" / "h2_fetch_client.py"
SWITCHED = r"kTLS TX on fd="
WROTE_BY_REFERENCE = r"\] DATA by reference"


def start_ktls_ats(ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, object], fault: int | None = None) -> ATS:
    """Start a BoringSSL ATS with kTLS on, serving OBJECTS from an origin.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param records: Extra records.
    :param fault: proxy.config.ssl.ktls.test_fault, passed through its environment override, which release builds ignore.
    """
    origin = services.origin("origin")
    add_objects(origin, OBJECTS)
    ats = ats_factory.create("ts", enable_tls=True)
    if not tls_library_is(ats, "BoringSSL"):
        pytest.skip("ATS-managed kTLS needs a BoringSSL build")
    ats.add_default_ssl_files()
    ats.records.update({"proxy.config.ssl.ktls.enabled": 1, MIN_SIZE: FRAME, **DEBUG_RECORDS, **records})
    if fault is not None:
        ats.set_environment("PROXY_CONFIG_SSL_KTLS_TEST_FAULT", str(fault))
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    skip_without_ktls(ats)
    return ats


def fetch_all(ats: ATS, curl: Curl, options: str) -> int:
    """Fetch every object from origin then cache; return the number of connections.

    :param ats: A started Traffic Server.
    :param curl: Transport-aware client.
    :param options: curl options.
    """
    connections = 0
    for path, length in OBJECTS.items():
        for attempt in ("origin", "cache"):
            result = curl.run_for(
                ats, f"--insecure --silent --max-time 20 {options} -H 'Host: {HOST}' https://127.0.0.1:{ats.https_port}{path}"
            )
            assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
            assert result.stdout == offset_body(length), (
                f"{path} ({attempt}): {len(result.stdout)} of {length} bytes, or corrupted; {close_counters(ats)}"
            )
            connections += 1
    return connections


def assert_by_reference_sessions(ats: ATS, protocol: str, by_reference: int, connections: int) -> None:
    """Over HTTP/2, mode 1 writes DATA by reference on every session with a body of full frames, and mode 2 on each of those whose
    switch came before its first such frame, which only a deferred switch can miss; HTTP/1.1 and mode 0 never do.

    :param ats: A started Traffic Server.
    :param protocol: curl protocol flag.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    :param connections: Connections that switched to kTLS, all from fetch_all() calls.
    """
    sessions = metric(ats, BY_REFERENCE_SESSIONS)
    referencing = connections // (2 * len(OBJECTS)) * REFERENCING
    if protocol != "--http2" or by_reference == 0:
        assert sessions == 0, f"{sessions} sessions wrote DATA by reference"
    elif by_reference == 1:
        assert sessions == referencing, f"{sessions} of {referencing} sessions wrote DATA by reference"
    else:
        deferred = metric(ats, "switch_deferred")
        assert referencing - deferred <= sessions <= referencing, (
            f"{sessions} of {referencing} sessions wrote DATA by reference, {deferred} switches deferred"
        )


def switched_by_cipher(ats: ATS) -> int:
    """The per-cipher switch counters' sum, which must equal tx_switched.

    :param ats: A started Traffic Server.
    """
    return sum(metric(ats, f"tx_switched_{cipher}") for cipher in ("aes128", "aes256", "chacha"))


@pytest.mark.parametrize(("protocol", "by_reference"), BY_REFERENCE_CASES)
@pytest.mark.parametrize("cork", (0, 1))
def test_ktls_switch(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, protocol: str, by_reference: int, cork: int
) -> None:
    """Bodies arrive intact and every connection switched, by ATS's count; DATA by reference still applies under kTLS.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param protocol: curl protocol flag.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    :param cork: proxy.config.ssl.ktls.cork.
    """
    ats = start_ktls_ats(ats_factory, services, {BY_REFERENCE: by_reference, "proxy.config.ssl.ktls.cork": cork})
    connections = fetch_all(ats, curl, f"--tlsv1.3 {protocol}")
    assert metric(ats, "tx_switched") == connections
    assert switched_by_cipher(ats) == connections
    assert_by_reference_sessions(ats, protocol, by_reference, connections)
    assert_clean(ats)


@pytest.mark.parametrize(
    "suite, counter",
    (
        ("TLS_AES_256_GCM_SHA384", "tx_switched_aes256"),
        ("TLS_CHACHA20_POLY1305_SHA256", "tx_switched_chacha"),
    ),
)
def test_ktls_switch_cipher(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, suite: str, counter: str) -> None:
    """AES-256-GCM, and ChaCha20-Poly1305 where the kernel has it and proxy.config.ssl.ktls.ciphers allows it, switch intact and
    count per cipher.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param suite: The only TLS 1.3 suite curl offers.
    :param counter: Per-cipher switch metric.
    """
    records = {}
    if "CHACHA" in suite:
        records["proxy.config.ssl.ktls.ciphers"] = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
    ats = start_ktls_ats(ats_factory, services, records)
    if "CHACHA" in suite and metric(ats, "cap.tx13_chacha") != 1:
        pytest.skip("the kernel has no TLS 1.3 ChaCha20-Poly1305 TX")
    connections = fetch_all(ats, curl, f"--tlsv1.3 --tls13-ciphers {suite} --http2")
    assert metric(ats, counter) == connections
    assert metric(ats, "tx_switched") == connections
    assert switched_by_cipher(ats) == connections
    assert_clean(ats)


@pytest.mark.parametrize("protocol", ("--http1.1", "--http2"))
def test_ktls_switch_from_corking_bio(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, protocol: str) -> None:
    """With proxy.config.ssl.server.write_msg_more, the corking BIO carries the handshake and is swapped for the sink.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param protocol: curl protocol flag.
    """
    ats = start_ktls_ats(ats_factory, services, {"proxy.config.ssl.server.write_msg_more": 1})
    connections = fetch_all(ats, curl, f"--tlsv1.3 {protocol}")
    assert metric(ats, "tx_switched") == connections
    assert_clean(ats)


@pytest.mark.parametrize(
    "fault, counter, deferred",
    (
        (1, "fallback_ulp_error", 0),
        (2, "fallback_tx_error", 0),
        (3, "fallback_flush", 2),
        (5, "fallback_ulp_unavailable", 0),
        (6, "fallback_not_connected", 0),
    ),
)
def test_ktls_fallback_fault(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, fault: int, counter: str, deferred: int
) -> None:
    """An injected failure at each switch step leaves the connection on BoringSSL, intact, and copying DATA under
    write_data_by_reference 2.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param fault: proxy.config.ssl.ktls.test_fault.
    :param counter: Fallback metric the fault increments.
    :param deferred: switch_deferred per connection: fault 3 blocks at the handshake's end and at the first write, then gives up.
    """
    ats = start_ktls_ats(ats_factory, services, {BY_REFERENCE: 2}, fault=fault)
    skip_without_test_fault(ats)
    connections = fetch_all(ats, curl, "--tlsv1.3 --http2")
    assert metric(ats, "tx_switched") == 0
    assert metric(ats, counter) == connections
    assert metric(ats, "switch_deferred") == deferred * connections
    assert metric(ats, BY_REFERENCE_SESSIONS) == 0
    if fault == 5:
        # ENOENT means the module went away: later connections fall back without trying.
        assert metric(ats, "cap.ulp") == 0
    assert_clean(ats)


@pytest.mark.parametrize(("protocol", "by_reference"), BY_REFERENCE_CASES)
def test_ktls_deferred_switch(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, protocol: str, by_reference: int
) -> None:
    """A switch deferred once by a blocked flush (test_fault 4) succeeds at the next write, with bodies intact; under
    write_data_by_reference 2, DATA goes by reference only after it, a sanity check: the deferral may clear at the session's
    first write, before any DATA, so Catch2 covers DATA while the switch is pending.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param protocol: curl protocol flag.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    """
    ats = start_ktls_ats(ats_factory, services, {BY_REFERENCE: by_reference, H2_WATER_MARK: WATER_MARK}, fault=4)
    skip_without_test_fault(ats)
    connections = fetch_all(ats, curl, f"--tlsv1.3 {protocol}")
    assert metric(ats, "tx_switched") == connections
    assert metric(ats, "switch_deferred") == connections
    assert metric(ats, "fallback_flush") == 0
    if by_reference != 2:
        assert_by_reference_sessions(ats, protocol, by_reference, connections)
    else:
        # Mode 2 copies until the switch, at the first write pass. Up to the water mark and one frame go into the write buffer
        # before that pass, so a longer body has DATA after it.
        spanning = 2 * sum(1 for length in OBJECTS.values() if length > WATER_MARK + FRAME)
        sessions = metric(ats, BY_REFERENCE_SESSIONS)
        assert spanning <= sessions <= REFERENCING, f"{sessions} of {REFERENCING} sessions by reference; {close_counters(ats)}"
        # A sanity check, as connections run one at a time: each by-reference line follows its own connection's switch line.
        switches = written = 0
        for line in debug_lines(ats, f"{SWITCHED}|{WROTE_BY_REFERENCE}"):
            if re.search(SWITCHED, line):
                switches += 1
            else:
                written += 1
                assert written <= switches, f"DATA by reference before its connection switched: {line}"
        assert written == sessions
    assert_clean(ats)


@pytest.mark.parametrize("end", ("alert", "fin"))
def test_ktls_close_during_deferred_switch(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, end: str) -> None:
    """A client that ends its connection while the switch is deferred (test_fault 3, no request, so no write pass) is closed
    cleanly, and ATS serves on.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param end: close_notify, or a FIN without one.
    """
    ats = start_ktls_ats(ats_factory, services, {}, fault=3)
    skip_without_test_fault(ats)
    result = services.process(
        f"close-{end}", [sys.executable, Path(__file__).with_name("tls_close_client.py"), str(ats.https_port), "--end", end]
    ).run(timeout=30)
    assert result.returncode == 0, result.output
    report = json.loads(result.stdout.strip().splitlines()[-1])
    assert report["ended"] in ("eof", "reset") and report["seconds"] < 5, f"{report} {close_counters(ats)}"
    assert metric(ats, "switch_deferred") == 1
    connections = fetch_all(ats, curl, "--tlsv1.3 --http1.1")
    assert metric(ats, "tx_switched") == 0
    assert metric(ats, "fallback_flush") == connections
    assert metric(ats, "switch_deferred") == 1 + 2 * connections
    assert_clean(ats)


@pytest.mark.parametrize(
    "options, counter",
    (
        ("--tls-max 1.2", "fallback_version"),
        ("--tlsv1.3 --tls13-ciphers TLS_CHACHA20_POLY1305_SHA256", "fallback_cipher"),
    ),
)
def test_ktls_fallback_negotiated(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, options: str, counter: str
) -> None:
    """TLS 1.2 and a cipher outside proxy.config.ssl.ktls.ciphers stay on BoringSSL, copying DATA under
    write_data_by_reference 2.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param options: curl TLS options.
    :param counter: Fallback metric expected.
    """
    ats = start_ktls_ats(
        ats_factory, services, {"proxy.config.ssl.ktls.ciphers": "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384", BY_REFERENCE: 2}
    )
    connections = fetch_all(ats, curl, f"{options} --http2")
    assert metric(ats, "tx_switched") == 0
    assert metric(ats, counter) == connections
    assert metric(ats, BY_REFERENCE_SESSIONS) == 0
    assert_clean(ats)


@pytest.mark.parametrize("max_record_size", (4096, -1))
def test_ktls_fallback_record_size(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, max_record_size: int) -> None:
    """A non-zero proxy.config.ssl.max_record_size warns at start-up and keeps every connection on BoringSSL.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param max_record_size: proxy.config.ssl.max_record_size.
    """
    ats = start_ktls_ats(ats_factory, services, {"proxy.config.ssl.max_record_size": max_record_size})
    wait_for_file_lines(
        ats.diags_log, re.escape(f"kTLS needs proxy.config.ssl.max_record_size 0, not {max_record_size}"), 1, timeout=10
    )
    connections = fetch_all(ats, curl, "--tlsv1.3 --http2")
    assert metric(ats, "tx_switched") == 0
    assert metric(ats, "fallback_record_size") == connections


def test_ktls_fallback_tunnel(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """A TLS connection ATS terminates for an SNI forward_route stays on BoringSSL, intact.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/small": OBJECTS["/small"]})
    ats = ats_factory.create("ts", enable_tls=True)
    if not tls_library_is(ats, "BoringSSL"):
        pytest.skip("ATS-managed kTLS needs a BoringSSL build")
    ats.add_default_ssl_files()
    ats.records.update(
        {"proxy.config.ssl.ktls.enabled": 1, "proxy.config.http.connect_ports": f"{ats.https_port} {origin.port}", **DEBUG_RECORDS}
    )
    ats.allow_private_connect()
    ats.write_config_file("sni.yaml", f"sni:\n- fqdn: tunnel.{HOST}\n  forward_route: 127.0.0.1:{origin.port}\n")
    origin.start()
    ats.start()
    skip_without_ktls(ats)
    result = curl.run_for(
        ats,
        f"--insecure --silent --max-time 20 --tlsv1.3 --http1.1 -H 'Host: {HOST}' "
        f"--resolve tunnel.{HOST}:{ats.https_port}:127.0.0.1 https://tunnel.{HOST}:{ats.https_port}/small",
    )
    assert result.returncode == 0 and result.stdout == offset_body(OBJECTS["/small"]), result.output
    assert metric(ats, "tx_switched") == 0
    assert metric(ats, "fallback_tunnel") == 1


def test_ktls_fallback_early_data(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A resumed connection whose 0-RTT data ATS accepted stays on BoringSSL; the full handshake before it switches.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    """
    ats = start_ktls_ats(
        ats_factory,
        services,
        {
            "proxy.config.ssl.server.session_ticket.enable": 1,
            "proxy.config.ssl.server.max_early_data": 16384,
            "proxy.config.ssl.server.allow_early_data_params": 0,
        },
    )
    request = f"GET /small HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode()
    session = ats.run_directory / "ktls-session.pem"
    early = ats.run_directory / "ktls-early.txt"
    early.write_bytes(request)
    s_client = ["openssl", "s_client", "-connect", f"127.0.0.1:{ats.https_port}", "-tls1_3", "-servername", HOST, "-ign_eof"]
    first = subprocess.run([*s_client, "-sess_out", str(session)], input=request, capture_output=True, timeout=20)
    assert offset_body(OBJECTS["/small"]).encode() in first.stdout and session.exists(), first.stdout.decode(errors="replace")[
        -2000:
    ]
    second = subprocess.run(
        [*s_client, "-sess_in", str(session), "-early_data", str(early)], stdin=subprocess.DEVNULL, capture_output=True, timeout=20
    )
    out = second.stdout.decode(errors="replace")
    assert "Early data was accepted" in out, out[-2000:]
    assert offset_body(OBJECTS["/small"]) in out, out[-2000:]
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "fallback_early_data") == 1


def test_ktls_recycled_vc(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """On one net thread, VCs that ran kTLS are reused by userspace TLS connections, and the reverse, intact; under
    write_data_by_reference 2 only the switched HTTP/2 sessions write DATA by reference.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    ats = start_ktls_ats(
        ats_factory,
        services,
        {"proxy.config.exec_thread.autoconfig.enabled": 0, "proxy.config.exec_thread.limit": 1, BY_REFERENCE: 2},
    )
    switched_h2 = fetch_all(ats, curl, "--tlsv1.3 --http2")
    switched = switched_h2 + fetch_all(ats, curl, "--tlsv1.3 --http1.1")
    close_notify = metric(ats, "close_notify_sent")
    deferred = metric(ats, "close_drain_deferred")
    flushes = metric(ats, "record_flush")
    userspace = fetch_all(ats, curl, "--tls-max 1.2 --http2") + fetch_all(ats, curl, "--tls-max 1.2 --http1.1")
    # A recycled VC keeps no kTLS state: userspace connections send no kernel close_notify, nor reach the close drainer.
    assert metric(ats, "close_notify_sent") == close_notify, close_counters(ats)
    assert metric(ats, "close_drain_deferred") == deferred, close_counters(ats)
    assert metric(ats, "record_flush") == flushes, close_counters(ats)
    again = fetch_all(ats, curl, "--tlsv1.3 --http2")
    switched += again
    switched_h2 += again
    assert metric(ats, "tx_switched") == switched
    assert metric(ats, "fallback_version") == userspace
    assert_by_reference_sessions(ats, "--http2", 2, switched_h2)
    assert_clean(ats)


def test_ktls_flip_by_reference(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """write_data_by_reference flipped 0 to 2 to 0 between fetches on one switched HTTP/2 connection: bodies arrive intact, and
    the session counts once, at its first DATA frame by reference. A live change reaches only transactions that start after
    HttpConfig reloads, so each flip waits until a fresh switched connection writes in the new mode.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client, for the probe connections.
    """
    ats = start_ktls_ats(ats_factory, services, {BY_REFERENCE: 0, "proxy.config.config_update_interval_ms": CONFIG_UPDATE_MS})
    large = f"get:/large={sha256_of(OBJECTS['/large'])}"
    flips = (2, 0)
    go = [ats.run_directory / f"flip-{mode}-{step}" for step, mode in enumerate(flips)]
    client = services.process(
        "flip-client",
        [
            sys.executable,
            H2_FETCH_CLIENT,
            str(ats.https_port),
            "--tls",
            "--authority",
            HOST,
            large,
            f"wait:{go[0]}",
            large,
            f"wait:{go[1]}",
            large,
        ],
    )
    client.start()
    probes = probe_sessions = 0  # Probe connections, and those of them that wrote DATA by reference
    for step, mode in enumerate(flips):
        client.wait_for_output("WAITING", count=step + 1, timeout=30)
        assert metric(ats, "tx_switched") == 1 + probes, close_counters(ats)
        # Mode 0 copied the first body; mode 2 referenced the second.
        assert metric(ats, BY_REFERENCE_SESSIONS) - probe_sessions == step
        flip = ats.traffic_ctl("config", "set", BY_REFERENCE, str(mode))
        assert flip.returncode == 0, flip.output
        deadline = time.monotonic() + MODE_WAIT_S
        while True:
            before = metric(ats, BY_REFERENCE_SESSIONS)
            result = curl.run_for(
                ats,
                f"--insecure --silent --max-time 20 --tlsv1.3 --http2 -H 'Host: {HOST}' https://127.0.0.1:{ats.https_port}/large",
            )
            assert result.returncode == 0 and result.stdout == offset_body(OBJECTS["/large"]), result.output[-500:]
            probes += 1
            wrote = metric(ats, BY_REFERENCE_SESSIONS) > before
            probe_sessions += wrote
            if wrote == (mode == 2):
                break
            assert time.monotonic() < deadline, f"no new switched connection wrote in mode {mode}"
        go[step].touch()
    result = client.wait(timeout=60)
    assert result.returncode == 0, result.output
    assert result.stdout.count("ok /large") == 1 + len(flips), result.output
    assert metric(ats, BY_REFERENCE_SESSIONS) - probe_sessions == 1
    assert metric(ats, "tx_switched") == 1 + probes, close_counters(ats)
    assert_clean(ats)
