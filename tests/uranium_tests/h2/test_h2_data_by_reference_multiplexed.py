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
"""Multiplexed cache hits on 1 MiB objects, each one fragment read into a 2 MiB buffer, are all written by reference."""

import hashlib
import re
import sys
import pytest
from tools.uranium.services import ATS, ATSFactory, Curl, ServiceFactory, debug_records, wait_for_debug_lines, wait_for_metric
from uranium_tests.h2.test_h2_data_by_reference import (
    CACHE_ATTEMPTS,
    FALLBACK,
    FETCH_CLIENT,
    RECORD,
    body_of,
    by_reference_sessions,
    cache_hits,
    metric,
    wait_for_cache_hits,
)

MIB = 1024 * 1024
ONE_MIB = MIB  # One doc just over 1 MiB with its header: Read into a 2 MiB buffer.
UNDER = MIB - 16384 + 123  # One doc under 1 MiB: Read into a 1 MiB buffer.
OBJECTS = 8  # Concurrent streams, each on its own object
ROUNDS = 2
PAD = "x" * 100  # Moves the body's end on the wire, so origin reads do not split its last 72 bytes into a second fragment
FRAGMENT_SIZE = MIB  # proxy.config.cache.target_fragment_size
BLOCK_SIZE = 256 * 1024  # proxy.config.http2.write_buffer_block_size
WATER_MARK = 32768  # proxy.config.http2.default_buffer_water_mark
FULL_FRAME = 9 + 16384  # Frame header and the largest DATA payload ATS sends
ONE_FRAGMENT = "proxy.process.cache.frags_per_doc.1"
STAT_SYNC_MS = 100  # proxy.config.raw_stat_sync_interval_ms
CAP_LINE = (
    r"by-reference pin cap=(\d+) fragment_allocation=(\d+) target_fragment_size=(\d+) block_allocation=(\d+) "
    r"write_buffer_block_size=(\d+) slots=(\d+) water_mark=(\d+)"
)


def start_ats(ats_factory: ATSFactory, services: ServiceFactory, bodies: dict[str, str]) -> ATS:
    origin = services.origin("origin")
    for path, body in bodies.items():
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: byref.example\r\n\r\n", "body": ""},
            {
                "headers": f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nCache-Control: max-age=300\r\nX-Pad: {PAD}\r\n\r\n",
                "body": body,
            },
        )
    ats = ats_factory.create("ts")
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2",
            RECORD: 1,
            "proxy.config.cache.target_fragment_size": FRAGMENT_SIZE,
            "proxy.config.http2.write_buffer_block_size": BLOCK_SIZE,
            "proxy.config.http2.default_buffer_water_mark": WATER_MARK,
            "proxy.config.raw_stat_sync_interval_ms": STAT_SYNC_MS,
            **debug_records("http2_cs"),
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    return ats


def warm(ats: ATS, curl: Curl, bodies: dict[str, str]) -> None:
    """Fill the cache, then re-fetch each object until it is a fresh hit, by which time its cache write has closed."""

    def fetch(path: str, attempt: str) -> None:
        result = curl.run_for(
            ats, f"--silent --http2-prior-knowledge -H 'Host: byref.example' http://127.0.0.1:{ats.http_port}{path}"
        )
        assert result.returncode == 0, result.output
        assert result.stdout == bodies[path], f"{path} ({attempt}): {len(result.stdout)} of {len(bodies[path])} bytes, or corrupted"

    for path in bodies:
        fetch(path, "origin")
        for attempt in range(1, CACHE_ATTEMPTS + 1):
            hits = cache_hits(ats)
            fetch(path, f"cache {attempt}")
            if wait_for_cache_hits(ats, hits + 1):
                break
        else:
            raise AssertionError(f"{path}: none of {CACHE_ATTEMPTS} fetches after the origin's was a cache hit")


@pytest.mark.parametrize("size", (ONE_MIB, UNDER), ids=("one_mib", "under_one_mib"))
def test_h2_data_by_reference_multiplexed(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, size: int) -> None:
    """Fetch OBJECTS cached objects on concurrent streams of one h2c connection, ROUNDS times, reading normally.

    Each object is one cache fragment, so each stream's DATA references one buffer. Frames under the water mark reference at
    most WATER_MARK // FULL_FRAME + 2 distinct buffers, a held tail included, and the cap has a slot for each, so no frame is
    copied (proxy.process.http2.data_by_reference_fallback), whatever the order the session sends the streams in.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param size: Object size: ONE_MIB reads into a 2 MiB buffer, UNDER into a 1 MiB buffer.
    """
    bodies = {f"/obj{i}": body_of(size, i) for i in range(OBJECTS)}
    ats = start_ats(ats_factory, services, bodies)
    one_fragment = metric(ats, ONE_FRAGMENT)
    warm(ats, curl, bodies)
    # Every object is one doc, so its DATA references a single buffer of the intended size class.
    wait_for_metric(ats, ONE_FRAGMENT, one_fragment + OBJECTS, timeout=1)

    fallback = metric(ats, FALLBACK)
    sessions = by_reference_sessions(ats)
    hits = cache_hits(ats)
    target = ",".join(f"{path}={hashlib.sha256(body.encode()).hexdigest()}" for path, body in bodies.items())
    result = services.process("client", [sys.executable, FETCH_CLIENT, str(ats.http_port), *[f"par:{target}"] * ROUNDS]).run(
        timeout=60
    )
    assert result.returncode == 0, result.output
    assert result.stdout.count("ok ") == OBJECTS * ROUNDS, result.output
    wait_for_metric(ats, "proxy.process.http2.data_by_reference_sessions", sessions + 1, timeout=1)
    wait_for_metric(ats, "proxy.process.http.cache_hit_fresh", hits + OBJECTS * ROUNDS, timeout=1)
    copies = metric(ats, FALLBACK) - fallback
    assert copies == 0, f"{copies} DATA frames copied at the pin cap"

    line = wait_for_debug_lines(ats, CAP_LINE, 1)[-1]
    cap, fragment, target_size, block, block_size, slots, water_mark = (int(v) for v in re.search(CAP_LINE, line).groups())
    assert (target_size, block_size, water_mark) == (FRAGMENT_SIZE, BLOCK_SIZE, WATER_MARK), line
    assert slots == WATER_MARK // FULL_FRAME + 2, line
    assert fragment == 2 * MIB and cap == max(slots * fragment, 4 * block), line
