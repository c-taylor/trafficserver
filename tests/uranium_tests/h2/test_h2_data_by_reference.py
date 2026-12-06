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
"""proxy.config.http2.write_data_by_reference: DATA payloads appended by reference arrive intact over TLS and h2c."""

import hashlib
import sys
import time
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, Curl, ServiceFactory, record_default, record_range

# 89 printable characters: a prime period exposes misplaced payloads.
ALPHABET = "".join(chr(c) for c in range(33, 122))
FRAGMENT = 1024 * 1024  # proxy.config.cache.target_fragment_size
FRAME = 16384  # SETTINGS_MAX_FRAME_SIZE: a full DATA payload
LARGE = FRAGMENT - FRAME + 123  # Many DATA frames, ending in a short one; one cache fragment, so within the pin cap.
SMALL = 4 * FRAME  # A few full DATA frames: from the origin, a read that also holds the headers leaves a short first frame.
CACHE_ATTEMPTS = 5  # Fetches allowed for a just-written object to become a fresh cache hit
FETCH_CLIENT = Path(__file__).with_name("h2_fetch_client.py")
CLIENT_RCVBUF = 16384  # The client's SO_RCVBUF, small to make ATS queue frames
RECORD = "proxy.config.http2.write_data_by_reference"
MIN_SIZE = "proxy.config.http2.write_data_by_reference_min_size"
MID = 5000  # One DATA frame: over 4 KiB, under one full frame.
CONFIG_UPDATE_MS = 20  # proxy.config.config_update_interval_ms: record callbacks, which carry a live change to HttpConfig
MODE_WAIT_S = 10  # The longest a live change may take to reach new transactions; HttpConfig reloads a second after it
FALLBACK = "proxy.process.http2.data_by_reference_fallback"
VALIDITY_CHECK_FAILED = "Validity check failed"  # The RPC's error for a value outside a record's range


def body_of(length: int, seed: int = 0) -> str:
    return ((ALPHABET * (length // len(ALPHABET) + 2))[seed:])[:length]


def metric(ats: ATS, name: str) -> int:
    result = ats.traffic_ctl("metric", "get", name)
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


def cache_hits(ats: ATS) -> int:
    return metric(ats, "proxy.process.http.cache_hit_fresh")


def by_reference_sessions(ats: ATS) -> int:
    return metric(ats, "proxy.process.http2.data_by_reference_sessions")


def writes_by_reference(mode: int, transport: str) -> bool:
    # Mode 2 needs a transport that sends iovecs directly: h2c here, as this test leaves kTLS off.
    return mode == 1 or (mode == 2 and transport == "h2c")


def wait_for_cache_hits(ats: ATS, count: int, timeout: float = 1.0) -> bool:
    # The metric updates at transaction teardown, which can trail END_STREAM.
    deadline = time.monotonic() + timeout
    while cache_hits(ats) < count:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


@pytest.mark.parametrize("transport", ("tls", "h2c"))
@pytest.mark.parametrize("by_reference, flip_to", ((0, 1), (1, 0), (0, 2), (2, 0)))
def test_h2_data_by_reference(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, transport: str, by_reference: int, flip_to: int
) -> None:
    """Fetch from origin then cache, multiplex, reset a stream, abort a connection and flip the toggle mid-session.

    proxy.process.http2.data_by_reference_sessions counts each session once, at its first DATA payload by reference. Each
    stream reads the record from its transaction, so a live change reaches the streams that start once HttpConfig has it.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param transport: tls for h2 over TLS, h2c for prior-knowledge plaintext HTTP/2.
    :param by_reference: proxy.config.http2.write_data_by_reference at start.
    :param flip_to: proxy.config.http2.write_data_by_reference after the flip.
    """
    bodies = {"/large": body_of(LARGE), "/large2": body_of(LARGE, 7), "/small": body_of(SMALL, 3)}
    ats = start_ats(
        ats_factory, services, bodies, {RECORD: by_reference, "proxy.config.config_update_interval_ms": CONFIG_UPDATE_MS}
    )
    digests = {path: hashlib.sha256(body.encode()).hexdigest() for path, body in bodies.items()}
    base, port = transport_args(ats, transport)

    def fetch_and_check(path: str, attempt: str) -> None:
        result = curl.run_for(ats, f"{base}{path}")
        assert result.returncode == 0, result.output
        expected = bodies[path]
        assert len(result.stdout) == len(expected), f"{path} ({attempt}): {len(result.stdout)} of {len(expected)} bytes"
        assert result.stdout == expected, f"{path} ({attempt}): body corrupted"

    fallback = metric(ats, FALLBACK)
    fetches = 0
    for path in bodies:
        fetch_and_check(path, "origin")
        fetches += 1
        # The cache write can complete after the response: re-fetch until one is a hit.
        for attempt in range(1, CACHE_ATTEMPTS + 1):
            hits = cache_hits(ats)
            fetch_and_check(path, f"cache {attempt}")
            fetches += 1
            if wait_for_cache_hits(ats, hits + 1):
                break
        else:
            raise AssertionError(f"{path}: none of {CACHE_ATTEMPTS} fetches after the origin's was a cache hit")
    # One session per fetch; sequential fetches stay within the default cap.
    sessions = by_reference_sessions(ats)
    assert sessions == (fetches if writes_by_reference(by_reference, transport) else 0)
    assert metric(ats, FALLBACK) == fallback

    def target(*paths: str) -> str:
        return ",".join(f"{path}={digests[path]}" for path in paths)

    # Multiplexed streams interleave clones of different objects; a reset stream leaves referencing frames queued.
    go_file = ats.run_directory / "flip"
    before_flip = [f"par:{target('/large', '/large2', '/small')}", "rst:/large", f"get:{target('/small')}"]
    after_flip = [f"par:{target('/large', '/large2')}"]
    tls_args = ["--tls"] if transport == "tls" else []
    client = services.process(
        "client",
        [
            sys.executable,
            FETCH_CLIENT,
            str(port),
            "--rcvbuf",
            str(CLIENT_RCVBUF),
            *tls_args,
            *before_flip,
            f"wait:{go_file}",
            *after_flip,
        ],
    )
    client.start()
    client.wait_for_output("WAITING", timeout=30)
    # The client's session counts if it started by reference.
    sessions += 1 if writes_by_reference(by_reference, transport) else 0
    assert by_reference_sessions(ats) == sessions
    flip = ats.traffic_ctl("config", "set", RECORD, str(flip_to))
    assert flip.returncode == 0, flip.output
    # Probe fresh sessions until one writes in the new mode: new transactions have it.
    deadline = time.monotonic() + MODE_WAIT_S
    while True:
        before = by_reference_sessions(ats)
        fetch_and_check("/small", "probe")
        wrote = by_reference_sessions(ats) > before
        sessions += wrote
        if wrote == writes_by_reference(flip_to, transport):
            break
        assert time.monotonic() < deadline, f"no new session wrote in mode {flip_to}"
    go_file.touch()
    result = client.wait(timeout=60)
    assert result.returncode == 0, result.output
    fetched = sum(len(step.split(",")) for step in before_flip + after_flip if not step.startswith("rst:"))
    assert result.stdout.count("ok ") == fetched, result.output
    # Streams that start after the flip use the new mode: counted if the session had not been.
    if writes_by_reference(flip_to, transport) and not writes_by_reference(by_reference, transport):
        sessions += 1
    assert by_reference_sessions(ats) == sessions

    # Abort with referencing frames queued, then fetch again. The client resets the connection once DATA arrives: curl
    # --limit-rate is no deadline over loopback, whose buffers can absorb the whole body.
    aborted = services.process(
        "abort", [sys.executable, FETCH_CLIENT, str(port), "--rcvbuf", str(CLIENT_RCVBUF), *tls_args, "abort:/large"]
    ).run(timeout=30)
    assert aborted.returncode == 0, aborted.output
    assert "aborted /large" in aborted.stdout, aborted.output
    fetch_and_check("/large", "after abort")
    # New sessions use the new mode.
    sessions += 2 if writes_by_reference(flip_to, transport) else 0
    assert by_reference_sessions(ats) == sessions


def test_h2_data_by_reference_default(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Unset, the record takes its documented default, under which sessions copy DATA.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    """
    bodies = {"/large": body_of(LARGE)}
    ats = start_ats(ats_factory, services, bodies, {})
    default = record_default(ats, RECORD)
    current = ats.traffic_ctl("config", "get", RECORD)
    assert current.returncode == 0, current.output
    assert current.stdout.split()[-1] == default, current.output
    base, _ = transport_args(ats, "h2c")
    for attempt in ("origin", "cache"):
        result = curl.run_for(ats, f"{base}/large")
        assert result.returncode == 0 and result.stdout == bodies["/large"], f"{attempt}: {len(result.stdout)} bytes"
    assert by_reference_sessions(ats) == (2 if writes_by_reference(int(default), "h2c") else 0)


def test_h2_data_by_reference_invalid(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """traffic_ctl config set refuses a value outside the registered range, leaving the record as it was, and accepts the
    range's top.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_ats(ats_factory, services, {"/small": body_of(SMALL)}, {})
    low, high = record_range(ats, RECORD)
    default = record_default(ats, RECORD)

    def current() -> str:
        result = ats.traffic_ctl("config", "get", RECORD)
        assert result.returncode == 0, result.output
        return result.stdout.split()[-1]

    def refused(value: int) -> None:
        result = ats.traffic_ctl("config", "set", RECORD, str(value))
        assert result.returncode != 0 and VALIDITY_CHECK_FAILED in result.output, result.output

    # The RPC checks and sets the value before replying: an accepted one shows at once, ahead of its update callback.
    for value in (low - 1, high + 1):
        refused(value)
        assert current() == default
    accepted = ats.traffic_ctl("config", "set", RECORD, str(high))
    assert accepted.returncode == 0, accepted.output
    assert current() == str(high)
    refused(high + 1)
    assert current() == str(high)


@pytest.mark.parametrize("min_size", (None, 4096), ids=("default", "4096"))
def test_h2_data_by_reference_min_size(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, min_size: int | None) -> None:
    """A payload shorter than the minimum is copied: a 5000-byte body goes by reference at a minimum of 4096, not the default.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param min_size: proxy.config.http2.write_data_by_reference_min_size, or None for the default.
    """
    bodies = {"/mid": body_of(MID)}
    ats = start_ats(ats_factory, services, bodies, {RECORD: 1, **({} if min_size is None else {MIN_SIZE: min_size})})
    minimum = int(record_default(ats, MIN_SIZE)) if min_size is None else min_size
    # The default is a full frame, so the body is copied there and referenced only at the lower minimum.
    assert (MID >= minimum) == (min_size is not None), minimum
    base, _ = transport_args(ats, "h2c")
    result = curl.run_for(ats, f"{base}/mid")
    assert result.returncode == 0 and result.stdout == bodies["/mid"], f"{len(result.stdout)} bytes"
    assert by_reference_sessions(ats) == (1 if MID >= minimum else 0)


def start_ats(ats_factory: ATSFactory, services: ServiceFactory, bodies: dict[str, str], records: dict[str, object]) -> ATS:
    origin = services.origin("origin")
    for path, body in bodies.items():
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: byref.example\r\n\r\n", "body": ""},
            {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nCache-Control: max-age=300\r\n\r\n", "body": body},
        )
    ats = ats_factory.create("ts", enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2 {ats.https_port}:ssl",
            "proxy.config.cache.target_fragment_size": FRAGMENT,
            **records,
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    return ats


def transport_args(ats: ATS, transport: str) -> tuple[str, int]:
    """curl arguments up to the path, and the port, for a transport."""
    if transport == "tls":
        return f"--insecure --silent --http2 -H 'Host: byref.example' https://127.0.0.1:{ats.https_port}", ats.https_port
    return f"--silent --http2-prior-knowledge -H 'Host: byref.example' http://127.0.0.1:{ats.http_port}", ats.http_port
