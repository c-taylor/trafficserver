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
"""HTTP/2 over TLS: Frame headers go out in records with their DATA payloads, copied or by reference."""

import hashlib
import json
import sys
from pathlib import Path
import pytest
from tools.uranium.services import ATSFactory, ServiceFactory

CLIENT = Path(__file__).with_name("tls_record_log_client.py")
LENGTH = 2 * 1024 * 1024 + 123
FRAME_HEADER = 9  # RFC 9113, Section 4.1


def body_of(length: int) -> str:
    return "".join(f"{i:07x}\n" for i in range(0, length, 8))[:length]


@pytest.mark.parametrize("by_reference", (0, 1))
def test_tls_h2_record_gather(ats_factory: ATSFactory, services: ServiceFactory, by_reference: int) -> None:
    """By reference, no record during DATA carries only a frame header: Each is gathered with the payload that follows.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param by_reference: proxy.config.http2.write_data_by_reference.
    """
    origin = services.origin("origin")
    origin.add_response(
        {"headers": "GET /obj HTTP/1.1\r\nHost: record.example\r\n\r\n", "body": ""},
        {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {LENGTH}\r\nCache-Control: max-age=300\r\n\r\n", "body": body_of(LENGTH)},
    )
    ats = ats_factory.create("ts", enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update({"proxy.config.http2.write_data_by_reference": by_reference})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()

    expected = hashlib.sha256(body_of(LENGTH).encode()).hexdigest()
    for attempt in ("origin", "cache"):
        result = services.process(
            f"client-{attempt}", [sys.executable, CLIENT, str(ats.https_port), "/obj", "--http2", "--host", "record.example"]
        ).run(timeout=60)
        assert result.returncode == 0, result.output
        report = json.loads(result.stdout.strip().splitlines()[-1])
        summary = {k: v for k, v in report.items() if k != "records"}
        assert report["ended"] == "complete", summary
        assert report["body_len"] == LENGTH and report["sha256"] == expected, summary
        # By reference, a record of FRAME_HEADER bytes or fewer during DATA is a frame header written apart from its payload.
        # A copy can end a pass with a full frame, leaving a record of its last FRAME_HEADER payload bytes.
        if by_reference:
            assert report["small_records_in_data"] == [], summary
        # Pass ends, which depend on timing, cut records short; Reported, not bounded.
        print(f"{attempt}: {report['data_bytes_in_full_records'] / report['data_bytes']:.3f} of DATA bytes in full records")
