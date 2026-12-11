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
"""traffic_ctl config set of write_msg_more: New connections cork as the record says; Existing ones keep theirs."""

import hashlib
import json
import re
import sys
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, OriginServer, ServiceFactory, debug_lines, debug_records, wait_for_debug_lines

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="MSG_MORE is Linux-only")

RECORD = "proxy.config.ssl.server.write_msg_more"
CLIENT = Path(__file__).with_name("tls_record_log_client.py")
MAX_PLAINTEXT = 16384  # SSL3_RT_MAX_PLAIN_LENGTH
LARGE = 64 * MAX_PLAINTEXT + 123  # Many records, ending in a short one.
CORK_BIO = r"cork BIO fd=\d+"
CORKED_WRITE = r"\bl=\d+ left=\d+ retry=[01] more=1\b"


def body_of(length: int) -> str:
    return "".join(f"{i:07x}\n" for i in range(0, length, 8))[:length]


def configure_origin(services: ServiceFactory) -> OriginServer:
    origin = services.origin("origin")
    origin.add_response(
        {"headers": "GET /large HTTP/1.1\r\nHost: record.example\r\n\r\n", "body": ""},
        {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {LARGE}\r\nCache-Control: max-age=300\r\n\r\n", "body": body_of(LARGE)},
    )
    return origin


def set_record(ats: ATS, value: int) -> None:
    """Set the record and wait until new connections read it."""
    line = re.escape(f"{RECORD}={value} for new connections")
    seen = len(debug_lines(ats, line))
    result = ats.traffic_ctl("config", "set", RECORD, str(value))
    assert result.returncode == 0, result.output
    wait_for_debug_lines(ats, line, seen + 1)


def check_fetches(output: str, count: int) -> None:
    report = json.loads(output.strip().splitlines()[-1])
    expected = [LARGE, hashlib.sha256(body_of(LARGE).encode()).hexdigest()]
    assert report["fetches"] == [expected] * count, {k: v for k, v in report.items() if k != "records"}


def test_write_msg_more_reload(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Flip the record 0, 1, 0 with a connection held across the first flip.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    origin = configure_origin(services)
    ats = ats_factory.create("ts", enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update({RECORD: 0, "proxy.config.ssl.max_record_size": 0, **debug_records("v_ssl|net_write_more")})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    command = [sys.executable, CLIENT, str(ats.https_port), "/large"]

    # A connection opened under 0, kept across the flip to 1, fetches before and after it.
    go_file = ats.run_directory / "go"
    held = services.process("held", [*command, "--wait-file", str(go_file)])
    held.start()
    held.wait_for_output("WAITING", timeout=30)
    set_record(ats, 1)
    go_file.touch()
    result = held.wait(timeout=30)
    assert result.returncode == 0, result.output
    check_fetches(result.stdout, 2)
    assert not debug_lines(ats, CORK_BIO), "the connection opened under 0 has a cork BIO"
    assert not debug_lines(ats, CORKED_WRITE), "the connection opened under 0 corked after the flip to 1"

    # A new connection under 1 corks; The cache hit has whole fragments to write, so its passes span several records.
    result = services.process("new-1", command).run(timeout=30)
    assert result.returncode == 0, result.output
    check_fetches(result.stdout, 1)
    assert len(debug_lines(ats, CORK_BIO)) == 1, "the connection opened under 1 has no cork BIO"
    corked = len(debug_lines(ats, CORKED_WRITE))
    assert corked > 0, "the connection opened under 1 never corked"

    # Back to 0: A new connection does not cork.
    set_record(ats, 0)
    result = services.process("new-0", command).run(timeout=30)
    assert result.returncode == 0, result.output
    check_fetches(result.stdout, 1)
    assert len(debug_lines(ats, CORK_BIO)) == 1, "the connection opened under 0 has a cork BIO"
    assert len(debug_lines(ats, CORKED_WRITE)) == corked, "the connection opened under 0 corked"
