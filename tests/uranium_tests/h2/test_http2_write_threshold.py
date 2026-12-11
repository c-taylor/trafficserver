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

import math
from pathlib import Path
import sys

import pytest

from tools.uranium.services import ATS, ATSFactory, DNSServer, ProcessService, ServiceFactory, record_default

TEST_DIRECTORY = Path(__file__).parent
TEST_SSL = TEST_DIRECTORY.parents[1] / "tools" / "ssl"
DEPRECATED = "proxy.config.http2.write_time_threshold is deprecated"


def configure_dns(services: ServiceFactory) -> DNSServer:
    """Resolve example.com to the local trickle server.

    :param services: Factory owning support services and their cleanup.
    """

    return services.dns("dns", default=["127.0.0.1"])


def configure_server(services: ServiceFactory, *, _server_port: int, _write_timeout: int) -> ProcessService:
    """Create the TLS HTTP/2 server that trickles frames.

    :param _server_port: Test-local server port configured by the test.
    :param _write_timeout: Test-local write timeout configured by the test.
    :param services: Factory owning support services and their cleanup.
    """

    return services.process(
        "server",
        (
            sys.executable,
            TEST_DIRECTORY / "trickle_server.py",
            str(_server_port),
            TEST_SSL / "server.pem",
            TEST_SSL / "server.key",
            str(_write_timeout),
        ),
        ready_port=_server_port,
    )


def configure_ats(
    ats_factory: ATSFactory,
    *,
    _dns: DNSServer,
    _server_port: int,
    _write_threshold: float,
    _write_time_threshold: int | None,
    _cork_timeout: int | None,
) -> ATS:
    """Configure outbound H2, the selected write thresholds and the cork timeout.

    :param _dns: Test-local dns configured by the test.
    :param _server_port: Test-local server port configured by the test.
    :param _write_threshold: Test-local write threshold configured by the test.
    :param _write_time_threshold: proxy.config.http2.write_time_threshold, or None to leave it unset.
    :param _cork_timeout: proxy.config.http2.cork.timeout, or None to leave it unset.
    :param ats_factory: Factory for isolated Traffic Server instances.
    """

    ats = ats_factory.create("ts", enable_tls=True, enable_cache=False)
    ats.add_default_ssl_files()
    ats.ssl_multicert_config.add_lines(
        (
            "ssl_multicert:",
            '  - dest_ip: "*"',
            "    ssl_cert_name: server.pem",
            "    ssl_key_name: server.key",
        )
    )
    ats.remap_config.add_line(f"map / https://example.com:{_server_port}/")
    ats.records.update(
        {
            "proxy.config.ssl.client.alpn_protocols": "h2,http/1.1",
            "proxy.config.http.server_session_sharing.pool": "thread",
            "proxy.config.ssl.client.verify.server.policy": "PERMISSIVE",
            "proxy.config.dns.nameservers": f"127.0.0.1:{_dns.port}",
            "proxy.config.dns.resolv_conf": "NULL",
            "proxy.config.http2.write_size_threshold": _write_threshold,
            "proxy.config.diags.debug.enabled": 0,
            "proxy.config.diags.debug.tags": "http",
        }
    )
    ats.records.update(
        {
            record: value
            for record, value in (
                ("proxy.config.http2.write_time_threshold", _write_time_threshold),
                ("proxy.config.http2.cork.timeout", _cork_timeout),
            )
            if value is not None
        }
    )
    return ats


def configure_client(services: ServiceFactory, *, _ats: ATS, _write_timeout: int) -> ProcessService:
    """Create the HTTP/2 client that measures frame delivery timing.

    :param _ats: Test-local ats configured by the test.
    :param _write_timeout: Test-local write timeout configured by the test.
    :param services: Factory owning support services and their cleanup.
    """

    return services.process(
        "client",
        (
            sys.executable,
            TEST_DIRECTORY / "trickle_client.py",
            "example.com",
            str(_ats.https_port),
            TEST_SSL / "server.pem",
            str(_write_timeout),
        ),
    )


@pytest.mark.parametrize(
    "write_time_threshold, cork_timeout, cadence",
    (
        (None, 10, 10),
        (20, None, 20),  # Only the deprecated record is set: It sets the cork timeout.
        (10, 80, 80),  # Both are set: cork.timeout is used.
    ),
)
def test_http2_write_threshold(
    ats_factory: ATSFactory,
    services: ServiceFactory,
    write_time_threshold: int | None,
    cork_timeout: int | None,
    cadence: int,
) -> None:
    """A body trickled a byte per ms, under proxy.config.http2.write_size_threshold, is flushed at the cork timeout.

    Both directions are checked: The client sees the response cadence and the origin the request cadence.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param write_time_threshold: proxy.config.http2.write_time_threshold, or None to leave it unset.
    :param cork_timeout: proxy.config.http2.cork.timeout, or None to leave it unset.
    :param cadence: The expected DATA cadence in ms.
    """
    write_threshold = 0.5
    _server_port = services.allocate_port()
    _dns = configure_dns(services)
    _server = configure_server(services, _server_port=_server_port, _write_timeout=cadence)
    _ats = configure_ats(
        ats_factory,
        _dns=_dns,
        _server_port=_server_port,
        _write_threshold=write_threshold,
        _write_time_threshold=write_time_threshold,
        _cork_timeout=cork_timeout,
    )
    _client = configure_client(services, _ats=_ats, _write_timeout=cadence)

    _dns.start()
    _server.start()
    _ats.start()
    # run() and wait() raise on a non-zero exit.
    _client.run(timeout=20)
    # The origin exits after the measured response, non-zero unless its DATA timing check passes.
    _server.wait(timeout=10)
    default = int(record_default(_ats, "proxy.config.http2.cork.timeout"))
    # The checks allow 20%: The cadence must differ from the default by more for the case to show the records apply.
    assert not math.isclose(cadence, default, rel_tol=0.2), (cadence, default)
    # Only an explicit write_time_threshold warns.
    assert (DEPRECATED in _ats.diags_log.read_text(errors="replace")) == (write_time_threshold is not None)
