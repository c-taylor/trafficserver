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
"""Origin-side by-reference: a large POST to an HTTP/2 origin arrives intact, survives an abort, and reuses the session."""

import hashlib
import sys
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, Curl, ServiceFactory

LARGE = 2 * 1024 * 1024 + 123
SSL = Path(__file__).parents[2] / "tools/ssl"


def body_of(length: int, seed: int) -> bytes:
    return (bytes(range(256)) * (length // 256 + 1))[seed : seed + length]


def metric(ats: ATS, name: str) -> int:
    result = ats.traffic_ctl("metric", "get", name)
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


@pytest.mark.parametrize("by_reference", (0, 1, 2))
def test_h2_origin_data_by_reference(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, by_reference: int) -> None:
    """POST a 2 MiB body through ATS to an HTTP/2 origin, which returns its SHA-256; abort one, reuse the session.

    Outbound DATA is written by reference under mode 1 (the origin session is an Http2CommonSession too), counted by
    proxy.process.http2.data_by_reference_sessions; the origin's digest proves the body arrived intact. Under mode 2 only the h2c
    client sessions write by reference: origin HTTP/2 runs over userspace TLS.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    """
    port = services.allocate_port()
    origin = services.process(
        "origin",
        [sys.executable, Path(__file__).with_name("sha_echo_origin.py"), str(port), SSL / "server.pem", SSL / "server.key"],
        ready_port=port,
    )
    ats = ats_factory.create("ts", enable_tls=True, enable_cache=False)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2",
            "proxy.config.ssl.client.alpn_protocols": "h2,http/1.1",
            "proxy.config.ssl.client.verify.server.policy": "PERMISSIVE",
            "proxy.config.http.server_session_sharing.pool": "thread",
            "proxy.config.http.server_session_sharing.match": "ip",
            "proxy.config.exec_thread.autoconfig.enabled": 0,
            "proxy.config.exec_thread.limit": 1,
            "proxy.config.http2.write_data_by_reference": by_reference,
        }
    )
    ats.remap_config.add_line(f"map / https://127.0.0.1:{port}")
    origin.start()
    ats.start()

    bodies = {"first": body_of(LARGE, 0), "second": body_of(LARGE, 7)}
    files = {}
    for name, body in bodies.items():
        path = ats.run_directory / f"{name}.bin"
        path.write_bytes(body)
        files[name] = path

    url = f"http://127.0.0.1:{ats.http_port}"
    base = f"--silent --http2-prior-knowledge -H 'Host: sha.example' {url}"

    def post(name: str) -> None:
        result = curl.run_for(ats, f"-X POST --data-binary @{files[name]} {base}/{name}")
        assert result.returncode == 0, result.output
        assert result.stdout == hashlib.sha256(bodies[name]).hexdigest(), f"{name}: origin digest {result.stdout}"

    fallback = metric(ats, "proxy.process.http2.data_by_reference_fallback")
    posts = 0
    post("first")
    posts += 1
    post("second")  # Reuses the pooled origin session (one ET_NET thread, match by ip).
    posts += 1
    # The abort leaves the socket's upload incomplete; ATS resets the origin stream.
    aborted = curl.run_for(ats, f"--silent --limit-rate 256k --max-time 1 -X POST --data-binary @{files['first']} {base}/abort")
    assert aborted.returncode != 0, "the rate-limited upload was expected to time out"
    post("first")  # ATS still serves after the abort.
    posts += 1

    sessions = metric(ats, "proxy.process.http2.data_by_reference_sessions")
    if by_reference == 1:
        # Origin sessions write the bodies by reference, at most one per upload; the client sessions' 64-byte digests are under the
        # by-reference minimum payload and copied.
        assert 1 <= sessions <= posts + 1, f"{sessions} sessions wrote DATA by reference over {posts + 1} uploads"
    elif by_reference == 2:
        # Origin HTTP/2 runs over userspace TLS, which copies, and the h2c client sessions' digests are under the minimum payload.
        assert sessions == 0, f"{sessions} sessions wrote DATA by reference under mode 2"
    else:
        assert sessions == 0, f"{sessions} sessions wrote by reference without the toggle"
    # The default cap holds an upload's queued blocks.
    assert metric(ats, "proxy.process.http2.data_by_reference_fallback") == fallback
