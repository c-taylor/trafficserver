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
"""The by-reference pin cap: A stalled reader pins at most the cap, and an idle session pins nothing."""

import hashlib
import re
import sys
import time
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, Curl, ServiceFactory, debug_records, wait_for_debug_lines, wait_for_metric

CLIENT = Path(__file__).with_name("h2_fetch_client.py")
ALPHABET = "".join(chr(c) for c in range(33, 122))
PATHS = ("/a", "/b", "/c", "/d")
# Each cache fragment is an IOBufferData of its own.
BLOCK_SIZE = 16384  # proxy.config.http2.write_buffer_block_size
FRAGMENT_SIZE = 65536  # proxy.config.cache.target_fragment_size
OBJECT = 16 * FRAGMENT_SIZE + 77
RCVBUF = 16384  # The client's SO_RCVBUF, so ATS's writes back up
SNDBUF = 65536  # proxy.config.net.sock_send_buffer_size_in: No send buffer autotuning to absorb the responses
WATER_MARK = 32768  # proxy.config.http2.default_buffer_water_mark
FULL_FRAME = 9 + 16384  # Frame header and the largest DATA payload ATS sends
STAT_SYNC_MS = 100  # proxy.config.raw_stat_sync_interval_ms: The pinned-bytes gauge is a derived metric, summed at each sync.
SETTLE_SYNCS = 3  # Syncs after which the gauge reflects the pins
WAIT_SYNCS = 50  # Syncs to wait for the gauge to reach a value
PINNED = "proxy.process.http2.data_by_reference_pinned_bytes"
FALLBACK = "proxy.process.http2.data_by_reference_fallback"
SESSIONS = "proxy.process.http2.data_by_reference_sessions"
CAP_LINE = (
    r"by-reference pin cap=(\d+) fragment_allocation=(\d+) target_fragment_size=(\d+) block_allocation=(\d+) "
    r"write_buffer_block_size=(\d+) slots=(\d+) water_mark=(\d+)"
)


def body_of(seed: int, length: int = OBJECT) -> str:
    return ((ALPHABET * (length // len(ALPHABET) + 2))[seed:])[:length]


def metric(ats: ATS, name: str) -> int:
    result = ats.traffic_ctl("metric", "get", name)
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


def pin_cap(ats: ATS) -> int:
    """The session cap from the session-start debug line, checked against the records the test set."""
    line = wait_for_debug_lines(ats, CAP_LINE, 1)[-1]
    cap, fragment, target, block, block_size, slots, water_mark = (int(v) for v in re.search(CAP_LINE, line).groups())
    assert (target, block_size, water_mark) == (FRAGMENT_SIZE, BLOCK_SIZE, WATER_MARK), line
    assert fragment >= target + target // 4 and block >= block_size, line
    assert slots == WATER_MARK // FULL_FRAME + 2, line
    assert cap == max(slots * fragment, 4 * block), line
    return cap


def wait_for_positive(ats: ATS, name: str) -> int:
    deadline = time.monotonic() + WAIT_SYNCS * STAT_SYNC_MS / 1000
    while (value := metric(ats, name)) <= 0:
        assert time.monotonic() < deadline, f"{name} stayed {value}"
        time.sleep(STAT_SYNC_MS / 1000)
    return value


def settle() -> None:
    time.sleep(SETTLE_SYNCS * STAT_SYNC_MS / 1000)


def start_ats(ats_factory: ATSFactory, services: ServiceFactory, bodies: dict[str, str], by_reference: int) -> ATS:
    origin = services.origin("origin")
    for path, body in bodies.items():
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: pin.example\r\n\r\n", "body": ""},
            {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nCache-Control: max-age=300\r\n\r\n", "body": body},
        )
    ats = ats_factory.create("ts", enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2 {ats.https_port}:ssl",
            "proxy.config.http2.write_data_by_reference": by_reference,
            "proxy.config.http2.write_buffer_block_size": BLOCK_SIZE,
            "proxy.config.cache.target_fragment_size": FRAGMENT_SIZE,
            "proxy.config.http2.default_buffer_water_mark": WATER_MARK,
            "proxy.config.net.sock_send_buffer_size_in": SNDBUF,
            "proxy.config.raw_stat_sync_interval_ms": STAT_SYNC_MS,
            **debug_records("http2_cs"),
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    return ats


def warm(ats: ATS, curl: Curl, bodies: dict[str, str]) -> None:
    """Fill the cache, then check each object is a hit."""
    for path, body in bodies.items():
        for attempt in ("origin", "cache"):
            hits = metric(ats, "proxy.process.http.cache_hit_fresh")
            result = curl.run_for(
                ats, f"--silent --http2-prior-knowledge -H 'Host: pin.example' http://127.0.0.1:{ats.http_port}{path}"
            )
            assert result.returncode == 0, result.output
            assert result.stdout == body, f"{path} ({attempt}): {len(result.stdout)} of {len(body)} bytes, or corrupted"
        wait_for_metric(ats, "proxy.process.http.cache_hit_fresh", hits + 1, timeout=WAIT_SYNCS * STAT_SYNC_MS / 1000)


def client_command(ats: ATS, transport: str, *steps: str) -> list[str | Path]:
    port = ats.https_port if transport == "tls" else ats.http_port
    command: list[str | Path] = [sys.executable, CLIENT, str(port), "--rcvbuf", str(RCVBUF), *steps]
    if transport == "tls":
        command.append("--tls")
    return command


def target(bodies: dict[str, str]) -> str:
    return ",".join(f"{path}={hashlib.sha256(body.encode()).hexdigest()}" for path, body in bodies.items())


@pytest.mark.parametrize("transport", ("tls", "h2c"))
@pytest.mark.parametrize("by_reference", (0, 1))
def test_h2_data_by_reference_pin_cap(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, transport: str, by_reference: int
) -> None:
    """Fetch four cached objects concurrently through a small receive buffer, holding the reads once each stream has DATA.

    Whilst held, by reference pins more than nothing and at most the cap. Copying never pins, so mode 0 pins nothing and counts
    no fallback (proxy.process.http2.data_by_reference_fallback). Full frames from four streams rarely exceed the cap's slots:
    test_h2_data_by_reference_attack.py's tiny frames exercise the copies past it.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param transport: tls for h2 over TLS, h2c for prior-knowledge plaintext HTTP/2.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    """
    bodies = {path: body_of(i) for i, path in enumerate(PATHS)}
    ats = start_ats(ats_factory, services, bodies, by_reference)
    warm(ats, curl, bodies)
    cap = pin_cap(ats)

    fallback = metric(ats, FALLBACK)
    hold = ats.run_directory / "resume"
    client = services.process("client", client_command(ats, transport, "--hold-file", str(hold), f"hold:{target(bodies)}"))
    client.start()
    client.wait_for_output("HOLDING", timeout=30)
    if by_reference:
        pinned = wait_for_positive(ats, PINNED)
        assert pinned <= cap, f"{pinned} bytes pinned over the {cap}-byte cap"
    else:
        settle()
        assert metric(ats, PINNED) == 0
    hold.touch()
    result = client.wait(timeout=60)
    assert result.returncode == 0, result.output
    assert result.stdout.count("ok ") == len(PATHS), result.output

    if not by_reference:
        copies = metric(ats, FALLBACK) - fallback
        assert copies == 0, f"{copies} copies counted without by-reference"
    wait_for_metric(ats, PINNED, 0, timeout=WAIT_SYNCS * STAT_SYNC_MS / 1000)


@pytest.mark.parametrize("transport", ("tls", "h2c"))
def test_h2_data_by_reference_pin_idle(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, transport: str) -> None:
    """An idle session whose last frames were written by reference pins nothing, whilst its connection stays open.

    The reader stays on the last frame's block until the next write, so the session releases that frame's data only once it
    drops its drained write buffer.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param transport: tls for h2 over TLS, h2c for prior-knowledge plaintext HTTP/2.
    """
    bodies = {"/obj": body_of(0)}
    ats = start_ats(ats_factory, services, bodies, 1)
    warm(ats, curl, bodies)

    sessions = metric(ats, SESSIONS)
    idle = ats.run_directory / "done"
    client = services.process("client", client_command(ats, transport, f"get:{target(bodies)}", f"wait:{idle}"))
    client.start()
    client.wait_for_output("WAITING", timeout=30)
    assert metric(ats, SESSIONS) == sessions + 1, "the session did not write DATA by reference"
    settle()
    wait_for_metric(ats, PINNED, 0, timeout=WAIT_SYNCS * STAT_SYNC_MS / 1000)
    assert metric(ats, "proxy.process.http2.current_client_connections") >= 1, "the idle connection closed"
    idle.touch()
    result = client.wait(timeout=30)
    assert result.returncode == 0, result.output
