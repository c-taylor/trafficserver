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
"""A client forcing small DATA frames from many streams, each on its own cached object, pins at most the session cap by
reference."""

import hashlib
import math
import re
import sys
import time
from pathlib import Path
import pytest
from tools.uranium.services import (
    ATS,
    ATSFactory,
    Curl,
    ProcessService,
    ServiceFactory,
    debug_lines,
    debug_records,
    wait_for_debug_lines,
    wait_for_metric,
)

CLIENT = Path(__file__).with_name("pin_attack_client.py")
ALPHABET = "".join(chr(c) for c in range(33, 122))
BLOCK_SIZE = 16384  # proxy.config.http2.write_buffer_block_size
FRAGMENT_SIZE = 65536  # proxy.config.cache.target_fragment_size
OBJECT = 3 * FRAGMENT_SIZE + 77  # Larger than one fragment
STREAMS = 16  # One object each, far more fragments than the cap holds
WINDOW = 8192  # SETTINGS_INITIAL_WINDOW_SIZE and each WINDOW_UPDATE: a DATA frame per grant, each pinning a whole fragment;
# the session logs its by-reference minimum payload, which must not exceed it.
FRAME_HEADER = 9  # RFC 9113, Section 4.1
FULL_FRAME = FRAME_HEADER + 16384  # The largest DATA frame ATS sends
WATER_MARK = 32768  # proxy.config.http2.default_buffer_water_mark
SNDBUF = 16384  # proxy.config.net.sock_send_buffer_size_in
RCVBUF = 4096  # The client's SO_RCVBUF
# Linux doubles SO_SNDBUF and SO_RCVBUF; grant twice what the socket buffers and the write buffer up to its water mark hold.
STALL_BYTES = 2 * (2 * SNDBUF + 2 * RCVBUF + WATER_MARK)
ROUNDS = math.ceil(STALL_BYTES / (STREAMS * (WINDOW + FRAME_HEADER)))
CONNECTIONS = 4  # The scaled case
STAT_SYNC_MS = 100  # proxy.config.raw_stat_sync_interval_ms: the pinned-bytes gauge is a derived metric, summed at each sync.
SAMPLES = 5  # Gauge samples while stalled, one per sync
SETTLE_SYNCS = 3  # Syncs after which the gauge reflects the pins
WAIT_SYNCS = 50  # Syncs to wait for the gauge to reach a value
HIT_SYNCS = 10  # Syncs to wait for a fetch's cache hit to count
CACHE_ATTEMPTS = 5  # Fetches allowed for a just-written object to become a fresh cache hit
# A session that finds its write buffer at high water: ATS, not only the client, has stalled.
NOT_WRITE_AVAIL = r"\[(\d+)\] \[\d+\] Not write avail"
HITS = "proxy.process.http.cache_hit_fresh"
PINNED = "proxy.process.http2.data_by_reference_pinned_bytes"
FALLBACK = "proxy.process.http2.data_by_reference_fallback"
CAP_LINE = (
    r"by-reference pin cap=(\d+) fragment_allocation=(\d+) target_fragment_size=(\d+) block_allocation=(\d+) "
    r"write_buffer_block_size=(\d+) slots=(\d+) water_mark=(\d+)"
)


def body_of(seed: int) -> str:
    return ((ALPHABET * (OBJECT // len(ALPHABET) + 2))[seed:])[:OBJECT]


def metric(ats: ATS, name: str) -> int:
    result = ats.traffic_ctl("metric", "get", name)
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


def wait_for_stall(ats: ATS, before: int, connections: int) -> None:
    """Wait until every attacking session has found its write buffer at high water, past the first ``before`` such lines."""
    deadline = time.monotonic() + wait_s(WAIT_SYNCS)
    while True:
        sessions = {re.search(NOT_WRITE_AVAIL, line).group(1) for line in debug_lines(ats, NOT_WRITE_AVAIL)[before:]}
        if len(sessions) >= connections:
            return
        assert time.monotonic() < deadline, f"{len(sessions)} of {connections} sessions stalled at the write buffer's high water"
        time.sleep(STAT_SYNC_MS / 1000)


def wait_s(syncs: int) -> float:
    return syncs * STAT_SYNC_MS / 1000


def pin_cap(ats: ATS) -> int:
    """The session cap from the session-start debug line, checked against the records the test set."""
    line = wait_for_debug_lines(ats, CAP_LINE, 1)[-1]
    cap, fragment, target, block, block_size, slots, water_mark = (int(v) for v in re.search(CAP_LINE, line).groups())
    assert (target, block_size, water_mark) == (FRAGMENT_SIZE, BLOCK_SIZE, WATER_MARK), line
    # A slot holds a fragment the cache wrote up to 1.25 times its target.
    assert fragment >= target + target // 4 and block >= block_size, line
    assert slots == WATER_MARK // FULL_FRAME + 2, line
    assert cap == max(slots * fragment, 4 * block), line
    # The attack must reach the cap, with frames long enough to go by reference.
    assert cap < STREAMS * fragment, line
    assert int(re.search(r"min_payload=(\d+)", line).group(1)) <= WINDOW, line
    return cap


def start_ats(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, bodies: dict[str, str], by_reference: int) -> ATS:
    origin = services.origin("origin")
    for path, body in bodies.items():
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: attack.example\r\n\r\n", "body": ""},
            {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nCache-Control: max-age=300\r\n\r\n", "body": body},
        )
    ats = ats_factory.create("ts")
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2",
            "proxy.config.http2.write_data_by_reference": by_reference,
            "proxy.config.http2.write_buffer_block_size": BLOCK_SIZE,
            "proxy.config.cache.target_fragment_size": FRAGMENT_SIZE,
            "proxy.config.http2.default_buffer_water_mark": WATER_MARK,
            "proxy.config.net.sock_send_buffer_size_in": SNDBUF,
            # Grants of WINDOW bytes give frames of WINDOW bytes: by reference only from a minimum at most that.
            "proxy.config.http2.write_data_by_reference_min_size": WINDOW,
            # No WINDOW_UPDATE defense: the cap must hold on its own, whatever the grant size.
            "proxy.config.http2.min_avg_window_update": 0,
            "proxy.config.raw_stat_sync_interval_ms": STAT_SYNC_MS,
            **debug_records("http2_cs|http2_con"),
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()

    def fetch(path: str, body: str, attempt: str) -> None:
        result = curl.run_for(
            ats, f"--silent --http2-prior-knowledge -H 'Host: attack.example' http://127.0.0.1:{ats.http_port}{path}"
        )
        assert result.returncode == 0, result.output
        assert result.stdout == body, f"{path} ({attempt}): {len(result.stdout)} of {len(body)} bytes, or corrupted"

    # Fill the cache, then check each object is a hit. The cache write can complete after the response: re-fetch until one
    # is a hit.
    for path, body in bodies.items():
        fetch(path, body, "origin")
        for attempt in range(1, CACHE_ATTEMPTS + 1):
            hits = metric(ats, HITS)
            fetch(path, body, f"cache {attempt}")
            if wait_for_hits(ats, hits + 1):
                break
        else:
            raise AssertionError(f"{path}: none of {CACHE_ATTEMPTS} fetches after the origin's was a cache hit")
    return ats


def wait_for_hits(ats: ATS, count: int) -> bool:
    deadline = time.monotonic() + wait_s(HIT_SYNCS)
    while metric(ats, HITS) < count:
        if time.monotonic() >= deadline:
            return False
        time.sleep(STAT_SYNC_MS / 1000)
    return True


def start_attackers(ats: ATS, services: ServiceFactory, bodies: dict[str, str], connections: int) -> list[ProcessService]:
    targets = ",".join(f"{path}={hashlib.sha256(body.encode()).hexdigest()}" for path, body in bodies.items())
    clients = []
    for i in range(connections):
        client = services.process(
            f"attacker-{i}",
            [
                sys.executable,
                CLIENT,
                str(ats.http_port),
                targets,
                "--window",
                str(WINDOW),
                "--rounds",
                str(ROUNDS),
                "--rcvbuf",
                str(RCVBUF),
                "--resume-file",
                ats.run_directory / "resume",
                "--exit-file",
                ats.run_directory / "exit",
            ],
        )
        client.start()
        clients.append(client)
    for client in clients:
        client.wait_for_output("STALLED", timeout=30)
    return clients


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="the grant is sized for Linux socket buffers, which double SO_SNDBUF and SO_RCVBUF; "
    "elsewhere the kernel can take it all, so no DATA frame stays queued or pinned",
)
@pytest.mark.parametrize("connections", (1, CONNECTIONS))
@pytest.mark.parametrize("by_reference", (0, 1))
def test_h2_data_by_reference_attack(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, by_reference: int, connections: int
) -> None:
    """Stall connections that each hold small frames from STREAMS streams; pins stay within the cap per connection, then drain.

    Every session must first find its write buffer at high water, so both modes are measured with ATS stalled. While stalled,
    by reference reaches the cap: frames of streams past it are copied (proxy.process.http2.data_by_reference_fallback), and the
    pinned bytes stay within connections x the cap the session logged. Copying never pins, so mode 0 pins and counts nothing.
    Once the clients read on, every body arrives intact and, with the connections still open, nothing stays pinned.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    :param connections: Attacking connections.
    """
    bodies = {f"/obj{i}": body_of(i) for i in range(STREAMS)}
    ats = start_ats(ats_factory, services, curl, bodies, by_reference)
    fallback = metric(ats, FALLBACK)
    before = len(debug_lines(ats, NOT_WRITE_AVAIL))
    clients = start_attackers(ats, services, bodies, connections)
    wait_for_stall(ats, before, connections)
    cap = pin_cap(ats)

    if by_reference:
        deadline = time.monotonic() + wait_s(WAIT_SYNCS)
        while metric(ats, FALLBACK) == fallback:
            assert time.monotonic() < deadline, "no DATA frame was copied at the cap"
            time.sleep(STAT_SYNC_MS / 1000)
        deadline = time.monotonic() + wait_s(WAIT_SYNCS)
        while (pinned := metric(ats, PINNED)) == 0:
            assert time.monotonic() < deadline, "nothing pinned while stalled"
            time.sleep(STAT_SYNC_MS / 1000)
    else:
        time.sleep(wait_s(SETTLE_SYNCS))
    for _ in range(SAMPLES):
        pinned = metric(ats, PINNED)
        if by_reference:
            assert 0 < pinned <= connections * cap, f"{pinned} bytes pinned by {connections} connections, cap {cap} each"
        else:
            assert pinned == 0, f"{pinned} bytes pinned without by-reference"
        time.sleep(STAT_SYNC_MS / 1000)
    if not by_reference:
        assert metric(ats, FALLBACK) == fallback

    (ats.run_directory / "resume").touch()
    for client in clients:
        client.wait_for_output("IDLE", timeout=60)
        assert client.output.count("ok ") == STREAMS, client.output
    wait_for_metric(ats, "proxy.process.http2.current_client_connections", connections, timeout=wait_s(WAIT_SYNCS))
    time.sleep(wait_s(SETTLE_SYNCS))
    wait_for_metric(ats, PINNED, 0, timeout=wait_s(WAIT_SYNCS))
    assert metric(ats, "proxy.process.http2.current_client_connections") == connections, "an idle connection closed"
    (ats.run_directory / "exit").touch()
    for client in clients:
        result = client.wait(timeout=30)
        assert result.returncode == 0, result.output
