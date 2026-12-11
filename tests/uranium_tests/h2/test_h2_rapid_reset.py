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
"""Rapid stream reset with the HTTP/2 flush timer, a smoke test: ATS stays up, sessions drain, and the resets arm no timer each."""

import re
import sys
from pathlib import Path

import pytest
from tools.uranium.services import ATSFactory, Curl, ServiceFactory, debug_lines, debug_records, wait_for_metric

SMALL = 16384  # One full DATA frame, served from cache: at the default by-reference minimum payload.


@pytest.mark.parametrize("by_reference", (0, 1))
def test_h2_rapid_reset_flush_timer(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, by_reference: int) -> None:
    """Burst HEADERS+RST_STREAM over several connections, then confirm ATS is intact and armed no timer per stream.

    By reference, reset streams leave frames referencing their response bodies queued.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    """
    origin = services.origin("origin")
    body = "x" * SMALL
    origin.add_response(
        {"headers": "GET /small HTTP/1.1\r\nHost: reset.example\r\n\r\n", "body": ""},
        {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {SMALL}\r\nCache-Control: max-age=300\r\n\r\n", "body": body},
    )
    ats = ats_factory.create("ts")
    connections = 4
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2",
            "proxy.config.http2.write_data_by_reference": by_reference,
            **debug_records("http2_con"),
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()

    # Warm the cache so each reset races against queued DATA.
    fetch = f"--silent --http2-prior-knowledge -H 'Host: reset.example' http://127.0.0.1:{ats.http_port}/small"
    warm = curl.run_for(ats, fetch)
    assert warm.returncode == 0 and warm.stdout == body, warm.output

    result = services.process(
        "client",
        [sys.executable, Path(__file__).with_name("rapid_reset_client.py"), str(ats.http_port), "--connections", str(connections)],
    ).run(timeout=60)
    assert result.returncode == 0, result.output
    assert "done" in result.stdout, result.output

    # ATS is alive and serves a fresh connection.
    assert ats.is_running, ats.process_output
    again = curl.run_for(ats, fetch)
    assert again.returncode == 0 and again.stdout == body, again.output

    wait_for_metric(ats, "proxy.process.http2.current_client_connections", 0, timeout=5)

    # A smoke bound, not an oracle: the debug line is this change's, so the bound guards against arming per reset stream, not
    # against the code before it. The object fits one DATA frame, which ends its stream, so no stream runs dry: at most one
    # arm per session, from the warm fetch, the reset connections and the final fetch, allows for a cache read in parts.
    sessions = 1 + connections + 1
    arming = len(debug_lines(ats, r"Arming flush timer"))
    assert arming <= sessions, f"{arming} flush timer arms over {sessions} sessions"

    for log in (ats.traffic_out, ats.diags_log):
        text = log.read_text(errors="replace") if log.exists() else ""
        assert re.search(r"FATAL|Fatal:|failed assertion", text) is None, text
