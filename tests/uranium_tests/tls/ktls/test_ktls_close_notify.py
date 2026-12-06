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
"""kTLS close_notify: ATS ends kernel-TLS connections with a close_notify control record, not a ragged EOF."""

import json
import sys
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, OriginServer, ServiceFactory
from uranium_tests.tls.ktls.ktls_helpers import (
    DEBUG_RECORDS,
    HOST,
    LINUX_KTLS,
    add_objects,
    assert_clean,
    close_counters,
    metric,
    sha256_of,
    skip_without_ktls,
    tls_library_is,
)

pytestmark = LINUX_KTLS

RECORD_CLIENT = Path(__file__).with_name("tls_record_client.py")
CLOSE_CLIENT = Path(__file__).with_name("tls_close_client.py")
H2_CLOSE_CLIENT = Path(__file__).with_name("h2_close_client.py")
SMALL = 100
LARGE = 1024 * 1024 + 123
MEDIUM = 100000


def start_ats(ats_factory: ATSFactory, origin: OriginServer, records: dict[str, object]) -> ATS:
    """Start a BoringSSL ATS with kTLS on in front of @a origin.

    :param ats_factory: Proxy factory.
    :param origin: A configured origin, not yet started.
    :param records: Extra records.
    """
    ats = ats_factory.create("ts", enable_tls=True)
    if not tls_library_is(ats, "BoringSSL"):
        pytest.skip("ATS-managed kTLS needs a BoringSSL build")
    ats.add_default_ssl_files()
    ats.records.update({"proxy.config.ssl.ktls.enabled": 1, **DEBUG_RECORDS, **records})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    skip_without_ktls(ats)
    return ats


def record_report(services: ServiceFactory, ats: ATS, name: str, *args: str) -> dict:
    """Run tls_record_client.py; return its report.

    :param services: Client factory.
    :param ats: A started Traffic Server.
    :param name: Unique process name.
    :param args: Path and client options.
    """
    result = services.process(name, [sys.executable, RECORD_CLIENT, str(ats.https_port), *args]).run(timeout=60)
    assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
    return json.loads(result.stdout.strip().splitlines()[-1])


def summary(report: dict) -> dict:
    """@a report without its record list, for failure messages."""
    return {key: value for key, value in report.items() if key != "records"}


@pytest.mark.parametrize("length", (SMALL, LARGE))
def test_ktls_close_notify(ats_factory: ATSFactory, services: ServiceFactory, length: int) -> None:
    """H1 Connection: close ends with one close_notify after the whole body, and nothing after it.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param length: Body length.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/obj": length})
    ats = start_ats(ats_factory, origin, {})
    for attempt in ("origin", "cache"):
        report = record_report(services, ats, f"client-{attempt}", "/obj", "--close")
        assert report["body_len"] == length, f"{attempt}: {summary(report)} {close_counters(ats)}"
        assert report["sha256"] == sha256_of(length), f"{attempt}: body corrupted; {summary(report)}"
        assert report["ended"] == "close_notify", f"{attempt}: {summary(report)} {close_counters(ats)}"
        assert report["after_close_notify"] == 0, f"{attempt}: bytes after close_notify: {summary(report)}"
    assert metric(ats, "tx_switched") == 2
    assert metric(ats, "close_notify_sent") == 2, close_counters(ats)
    assert_clean(ats)


def test_ktls_close_notify_half_close(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A POST with Connection: close half-closes: close_notify goes out with the response, through do_io_shutdown, and the close
    that follows at the half-close timeout sends no second one.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    origin = services.origin("origin")
    origin.add_response(
        {"headers": f"POST /post HTTP/1.1\r\nHost: {HOST}\r\n\r\n", "body": "p" * SMALL},
        {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {MEDIUM}\r\n\r\n", "body": "r" * MEDIUM},
    )
    # The half-closed session waits this long for the client to close, then closes.
    timeout_s = 3
    ats = start_ats(ats_factory, origin, {"proxy.config.http.keep_alive_no_activity_timeout_in": timeout_s})
    # The client keeps its side open past ATS's timeout, so do_io_close runs with close_notify already sent.
    report = record_report(
        services, ats, "post-client", "/post", "--close", "--post", str(SMALL), "--after-wait", str(3 * timeout_s)
    )
    assert report["status"] == "HTTP/1.1 200 OK" and report["body_len"] == MEDIUM, f"{summary(report)} {close_counters(ats)}"
    assert report["ended"] == "close_notify", f"{summary(report)} {close_counters(ats)}"
    # Sent with the response, not at the timeout.
    assert report["close_notify_ms"] < timeout_s * 1000 / 2, summary(report)
    assert report["after_close_notify"] == 0, f"bytes after close_notify: {summary(report)}"
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "close_notify_sent") == 1, close_counters(ats)
    assert_clean(ats)


def test_ktls_peer_fin_first(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A client that sends its request and then a FIN at once gets no close_notify, which it could answer only with a reset, and
    the connection closes cleanly.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/obj": MEDIUM})
    ats = start_ats(ats_factory, origin, {})
    # Pause first, so the switch is live: a FIN that arrives with the client's Finished fails TCP_ULP with ENOTCONN.
    result = services.process(
        "fin-client", [sys.executable, CLOSE_CLIENT, str(ats.https_port), "--pause", "0.5", "--request", "/obj", "--end", "fin"]
    ).run(timeout=30)
    assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
    report = json.loads(result.stdout.strip().splitlines()[-1])
    assert report["ended"] in ("eof", "reset") and report["seconds"] < 5, f"{report} {close_counters(ats)}"
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "close_notify_sent") == 0, f"{report} {close_counters(ats)}"
    assert_clean(ats)


def test_ktls_close_notify_h2_idle(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """An H2 session closed by its inactivity timeout ends with close_notify; ATS sends no GOAWAY on that path.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/obj": MEDIUM})
    ats = start_ats(ats_factory, origin, {"proxy.config.http2.no_activity_timeout_in": 1})
    result = services.process("h2-client", [sys.executable, H2_CLOSE_CLIENT, str(ats.https_port), "/obj"]).run(timeout=30)
    assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
    assert f"received={MEDIUM} " in result.stdout, f"{result.output}\n{close_counters(ats)}"
    assert "ended=close_notify" in result.stdout, f"{result.output}\n{close_counters(ats)}"
    assert metric(ats, "tx_switched") == 1
    assert metric(ats, "close_notify_sent") == 1, close_counters(ats)
    assert_clean(ats)
