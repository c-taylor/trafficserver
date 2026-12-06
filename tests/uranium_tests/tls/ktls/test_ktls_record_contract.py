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
"""kTLS record contract: full records in bulk, one closing record per push, and timer pushes close an open record."""

import json
import re
import sys
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, Curl, ServiceFactory, debug_lines, offset_body, wait_for_debug_lines
from uranium_tests.tls.ktls.ktls_helpers import (
    DEBUG_RECORDS,
    HOST,
    LINUX_KTLS,
    MAX_RECORD_PAYLOAD,
    add_objects,
    close_counters,
    metric,
    sha256_of,
    skip_without_ktls,
    tls_library_is,
)

pytestmark = LINUX_KTLS

HUGE = 5 * 1024 * 1024
SMALL = 100
# A TLS 1.3 record of a full payload: header, payload, inner content type, AEAD tag.
FULL_RECORD = 5 + MAX_RECORD_PAYLOAD + 1 + 16
APPLICATION_DATA = 23
H2_DIR = Path(__file__).parents[2] / "h2"
RECORD_CLIENT = Path(__file__).with_name("tls_record_client.py")
# A held segment waits for TCP's probe timer, at least 200 ms (TCP_RTO_MIN): anything well under it was pushed.
PROBE_TIMER_S = 0.2
PROMPT_S = 0.15
QUEUED_PUSH = "push left to queued pass"


def ktls_ats(ats_factory: ATSFactory, records: dict[str, object], origin_port: int) -> ATS:
    """Start a BoringSSL ATS with kTLS on in front of an origin.

    :param ats_factory: Proxy factory.
    :param records: Extra records.
    :param origin_port: The origin's port.
    """
    ats = ats_factory.create("ts", enable_tls=True)
    if not tls_library_is(ats, "BoringSSL"):
        pytest.skip("ATS-managed kTLS needs a BoringSSL build")
    ats.add_default_ssl_files()
    ats.records.update({"proxy.config.ssl.ktls.enabled": 1, **DEBUG_RECORDS, **records})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin_port}/")
    ats.start()
    skip_without_ktls(ats)
    return ats


@pytest.mark.parametrize("cork", (0, 1))
def test_ktls_record_contract(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, cork: int) -> None:
    """Bulk bodies go out in full records, small ones promptly, and H2 hand-offs end in a record-closing push.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param curl: Transport-aware client.
    :param cork: proxy.config.ssl.ktls.cork.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/huge": HUGE, "/small": SMALL})
    origin.start()
    ats = ktls_ats(ats_factory, {"proxy.config.ssl.ktls.cork": cork}, origin.port)
    switched = 0
    for attempt in ("origin", "cache"):
        result = services.process(f"records-{attempt}", [sys.executable, RECORD_CLIENT, str(ats.https_port), "/huge"]).run(
            timeout=60
        )
        assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
        report = json.loads(result.stdout.strip().splitlines()[-1])
        summary = {key: value for key, value in report.items() if key != "records"}
        # Records describe kernel TLS only once the connection switched.
        assert metric(ats, "tx_switched") > switched, f"{attempt}: not switched; {summary}"
        switched = metric(ats, "tx_switched")
        assert report["body_len"] == HUGE, f"{attempt}: {summary} {close_counters(ats)}"
        assert report["sha256"] == sha256_of(HUGE), f"{attempt}: body corrupted; {summary}"
        data = [size for kind, size, _ in report["records"] if kind == APPLICATION_DATA]
        full = sum(size for size in data if size == FULL_RECORD)
        assert full >= 0.9 * sum(data), f"{attempt}: only {full} of {sum(data)} bytes in full records; {summary}"

    # A small cached object leaves no record open for the probe timer.
    for _ in range(2):
        result = curl.run_for(
            ats, f"--insecure --silent --tlsv1.3 -w '\\n%{{time_total}}' -H 'Host: {HOST}' https://127.0.0.1:{ats.https_port}/small"
        )
        assert result.returncode == 0, result.output
    assert float(result.stdout.rpartition("\n")[2]) < PROMPT_S, result.stdout

    if cork:
        # HTTP/2 bulk hands off with more to come; END_STREAM must close the open record.
        queued_pushes = len(debug_lines(ats, QUEUED_PUSH))
        tail_pushes = metric(ats, "cork_tail_push")
        flushes = metric(ats, "record_flush")
        result = curl.run_for(
            ats,
            f"--insecure --silent --http2 --max-time 20 -o /dev/null -w '%{{time_starttransfer}} %{{time_total}}' "
            f"-H 'Host: {HOST}' https://127.0.0.1:{ats.https_port}/huge",
        )
        assert result.returncode == 0, result.output
        first_byte, seconds = result.stdout.split()
        assert float(seconds) - float(first_byte) < PROMPT_S, f"/huge (H2) took {seconds} s, first byte at {first_byte} s"
        if metric(ats, "cork_tail_push") > tail_pushes:
            # Every kernel with the ULP has cmsg flush (test_ktls_capability_gauges): the push closed the record.
            assert metric(ats, "record_flush") > flushes, close_counters(ats)
        else:
            # Queued data at END_STREAM: the queued pass's last sendmsg() closes the record, so no tail push runs.
            wait_for_debug_lines(ats, QUEUED_PUSH, queued_pushes + 1)


def test_ktls_timer_push(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A dry stream's frames reach the client within proxy.config.http2.write_time_threshold, not the probe timer: the timer's
    write pass closes its last kTLS record.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    lead_s, hold_ms = 0.3, 10
    port = services.allocate_port()
    origin = services.process(
        "origin",
        [
            sys.executable,
            H2_DIR / "drip_origin.py",
            str(port),
            "--first",
            "1000",
            "--rest",
            "1000",
            "--lead",
            str(lead_s),
            "--hold",
            "2",
        ],
        ready_port=port,
    )
    origin.start()
    ats = ktls_ats(ats_factory, {"proxy.config.http2.write_time_threshold": hold_ms, "proxy.config.http.cache.http": 0}, port)
    result = services.process("client", [sys.executable, H2_DIR / "drip_client.py", str(ats.https_port), "--tls"]).run(timeout=30)
    assert result.returncode == 0, result.output
    assert "received=2000" in result.stdout, result.output
    gap_ms = int(re.search(r"first_data_after_headers_ms=(\d+)", result.stdout).group(1))
    # A record left open would wait for the probe timer.
    assert gap_ms < (lead_s + PROBE_TIMER_S) * 1000, f"first DATA arrived {gap_ms} ms after the headers"
    assert metric(ats, "tx_switched") == 1


def test_ktls_cork_reload(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """proxy.config.ssl.ktls.cork reloads for new connections: at 0, HTTP/2 bulk leaves no corked tail to push.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/huge": HUGE})
    origin.start()
    ats = ktls_ats(ats_factory, {}, origin.port)

    def pushes() -> int:
        """Corked-tail pushes, run or left to a queued pass."""
        return metric(ats, "cork_tail_push") + len(debug_lines(ats, QUEUED_PUSH))

    def fetch() -> None:
        result = curl.run_for(
            ats, f"--insecure --silent --http2 --max-time 20 -H 'Host: {HOST}' https://127.0.0.1:{ats.https_port}/huge"
        )
        assert result.returncode == 0 and result.stdout == offset_body(HUGE), f"{len(result.stdout)} bytes; {close_counters(ats)}"

    before = pushes()
    fetch()
    assert pushes() > before, "cork 1: an HTTP/2 hand-off left no corked tail"

    result = ats.traffic_ctl("config", "set", "proxy.config.ssl.ktls.cork", "0")
    assert result.returncode == 0, result.output
    wait_for_debug_lines(ats, r"proxy\.config\.ssl\.ktls\.cork=0 for new kTLS connections", 1, timeout=30)
    switched, before = metric(ats, "tx_switched"), pushes()
    fetch()
    assert metric(ats, "tx_switched") > switched, close_counters(ats)
    assert pushes() == before, "cork 0: a new connection still corked"
