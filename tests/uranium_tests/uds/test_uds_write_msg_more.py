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
"""HTTP/1.1 over a Unix domain socket stays intact with both write_msg_more records set, and the socket never corks.

HTTP/1.1 only: Http2SessionAccept applies IP ACLs to the peer address, so it refuses every HTTP/2 client on a Unix domain socket.
"""

import re
import sys
import pytest
from tools.uranium.services import ATSFactory, Curl, ServiceFactory, debug_lines, debug_records

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="MSG_MORE is Linux-only")

LENGTHS = {"/large": 1024 * 1024 + 123, "/small": 100}
STALL_S = 1.0  # A stall guard on body time.
LATCHED = re.compile(r"net\.write_msg_more latched fd=\d+ peer_port=(\d+)")


def body_of(length: int) -> str:
    return "".join(f"{i:07x}\n" for i in range(0, length, 8))[:length]


def test_uds_write_msg_more(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """HTTP/1.1 over a Unix domain socket arrives intact; Only the TCP connection to the origin latches the record.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Curl runner; The socket is passed explicitly.
    """
    origin = services.origin("origin")
    for path, length in LENGTHS.items():
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: uds.example\r\n\r\n", "body": ""},
            {
                "headers": f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nCache-Control: max-age=300\r\n\r\n",
                "body": body_of(length),
            },
        )
    ats = ats_factory.create("ts")
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port} {ats.uds_path}",
            "proxy.config.net.write_msg_more": 1,
            "proxy.config.ssl.server.write_msg_more": 1,
            **debug_records("net_write_more"),
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()

    for path, length in LENGTHS.items():
        for attempt in ("origin", "cache"):
            result = curl.run(
                f"--silent --max-time 10 --unix-socket {ats.uds_path} --http1.1 "
                f"-w '\\n%{{time_starttransfer}} %{{time_total}}' -H 'Host: uds.example' http://uds.example{path}"
            )
            assert result.returncode == 0, result.output
            body, _, timing = result.stdout.rpartition("\n")
            first_byte, total = (float(t) for t in timing.split())
            assert body == body_of(length), f"{path} ({attempt}): {len(body)} of {length} bytes or corrupted"
            assert total - first_byte < STALL_S, f"{path} ({attempt}): body took {total - first_byte:.3f} s"

    ports = [int(LATCHED.search(line).group(1)) for line in debug_lines(ats, LATCHED.pattern)]
    assert ports and set(ports) == {origin.port}, ports
    # No write intent reaches this socket, so no push runs, nor fails.
    assert not debug_lines(ats, "push corked tail|push left to queued pass")
