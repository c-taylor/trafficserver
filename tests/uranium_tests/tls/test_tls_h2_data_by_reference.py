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
"""HTTP/2 over TLS: multi-record, single-record and slowly read bodies arrive intact, copied or by reference."""

import hashlib
import sys
from pathlib import Path

import pytest
from tools.uranium.services import ATS, ATSFactory, Curl, ServiceFactory, offset_body, record_default

HOST = "byref.example"
MAX_PLAINTEXT = 16384  # SSL3_RT_MAX_PLAIN_LENGTH
DYNAMIC_THRESHOLD = 1000000  # SSL_DEF_TLS_RECORD_BYTE_THRESHOLD: dynamic sizing writes packet-sized records below it.
LARGE = DYNAMIC_THRESHOLD + 4 * MAX_PLAINTEXT + 123  # Full records past the dynamic threshold, ending in a short one.
SMALL = 100  # One record; one DATA frame under the by-reference minimum payload.
SLOW = 4 * 1024 * 1024  # Read slowly through a small receive buffer, so writes hit WANT_WRITE.
SNDBUF = 65536  # proxy.config.net.sock_send_buffer_size_in: no send buffer autotuning to absorb the slow response
SLOW_CLIENT = Path(__file__).with_name("slow_h2_client.py")
MIN_SIZE = "proxy.config.http2.write_data_by_reference_min_size"
OBJECTS = {"/large": LARGE, "/small": SMALL, "/slow": SLOW}
# (write_data_by_reference, max_record_size); under userspace TLS 2 copies, as 0 does.
CASES = [(ref, size) for ref in (0, 1) for size in (-1, 0, 4096)] + [(2, 0)]


def metric(ats: ATS, name: str) -> int:
    result = ats.traffic_ctl("metric", "get", name)
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


def fetch(curl: Curl, ats: ATS, path: str, length: int) -> None:
    """GET path over HTTP/2 on a new connection and check the body."""
    result = curl.run(f"--insecure --silent --max-time 10 --http2 -H 'Host: {HOST}' https://127.0.0.1:{ats.https_port}{path}")
    assert result.returncode == 0, result.output
    assert len(result.stdout) == length, f"{path}: {len(result.stdout)} of {length} bytes"
    assert result.stdout == offset_body(length), f"{path}: body corrupted"


def fetch_slowly(services: ServiceFactory, ats: ATS, name: str, path: str, length: int) -> None:
    """GET path with a reader that TCP pushes back on, and check the body."""
    # A small SO_RCVBUF and a fixed SO_SNDBUF make TCP push back whatever the congestion control or tcp_wmem: curl --limit-rate
    # throttles HTTP/2 through flow control, and loopback buffers can absorb a whole body.
    result = services.process(
        name,
        [
            sys.executable,
            SLOW_CLIENT,
            str(ats.https_port),
            path,
            "--host",
            HOST,
            "--length",
            str(length),
            "--sha256",
            hashlib.sha256(offset_body(length).encode()).hexdigest(),
        ],
    ).run(timeout=60)
    assert result.returncode == 0, result.output


@pytest.mark.parametrize(("by_reference", "max_record_size"), CASES)
def test_tls_h2_data_by_reference(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, by_reference: int, max_record_size: int
) -> None:
    """Bodies arrive intact from origin and then from cache, and the sessions that wrote by reference are counted.

    max_record_size -1 is dynamic sizing, 0 full records and 4096 a fixed size above a packet. The slow reader makes writes
    block, so the TLS library retries them with by-reference blocks gathered into records.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    :param max_record_size: proxy.config.ssl.max_record_size.
    """
    origin = services.origin("origin")
    for path, length in OBJECTS.items():
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n", "body": ""},
            {
                "headers": f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nCache-Control: max-age=300\r\n\r\n",
                "body": offset_body(length),
            },
        )
    ats = ats_factory.create("ts", enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.http2.write_data_by_reference": by_reference,
            "proxy.config.net.sock_send_buffer_size_in": SNDBUF,
            "proxy.config.ssl.max_record_size": max_record_size,
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()

    for path, length in OBJECTS.items():
        nodata = metric(ats, "proxy.process.net.calls_to_write_nodata")
        for attempt in ("origin", "cache"):
            if path == "/slow":
                fetch_slowly(services, ats, f"slow-{attempt}", path, length)
            else:
                fetch(curl, ats, path, length)
        if path == "/slow":
            assert metric(ats, "proxy.process.net.calls_to_write_nodata") > nodata, "the slow reader never blocked a write"
    expected = 0
    # Mode 2 copies over userspace TLS.
    if by_reference == 1:
        # A body under the minimum payload is copied: its two sessions do not count.
        minimum = int(record_default(ats, MIN_SIZE))
        expected = sum(2 for length in OBJECTS.values() if length >= minimum)
    sessions = metric(ats, "proxy.process.http2.data_by_reference_sessions")
    assert sessions == expected, f"{sessions} by-reference sessions, expected {expected} of {2 * len(OBJECTS)}"
