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
"""proxy.config.ssl.ktls.enabled with OpenSSL: The library moves TLS 1.3 transmit to the kernel at start-up."""

import hashlib
import os
import sys
from pathlib import Path

import pytest
from tools.uranium.services import ATSFactory, Curl, ServiceFactory
from uranium_tests.tls.openssl_ktls import kernel_has_ulp, openssl_cli_has_ktls, openssl_release

TLS_STAT = Path("/proc/net/tls_stat")
LENGTH = 1024 * 1024 + 123

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux kTLS")


def body_of(length: int) -> str:
    return "".join(f"{i:07x}\n" for i in range(0, length, 8))[:length]


def tx_sw() -> int:
    """TlsTxSw: Connections whose transmit the kernel switched to software kTLS, in this network namespace."""
    for line in TLS_STAT.read_text().splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] == "TlsTxSw":
            return int(fields[1])
    raise AssertionError(f"no TlsTxSw in {TLS_STAT}")


def test_tls_openssl_ktls(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """The same TLS 1.3 fetch leaves TlsTxSw unchanged with kTLS off and raises it by exactly one with kTLS on.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    library = ats_factory.tls_library()
    # BoringSSL and AWS-LC report "OpenSSL 1.1.1 (compatible; ...)" and have no SSL_OP_ENABLE_KTLS.
    release = openssl_release(library)
    if release is None or release < (3, 0):
        pytest.skip(f"needs OpenSSL 3 or later kTLS, ATS links {library!r}")
    if not openssl_cli_has_ktls(release):
        pytest.skip(f"cannot confirm that {library!r} was built with kTLS")
    if not kernel_has_ulp():
        pytest.skip("the kernel offers no TLS ULP (CONFIG_TLS)")

    origin = services.origin("origin")
    for enabled in (0, 1):
        origin.add_response(
            {"headers": f"GET /ktls{enabled} HTTP/1.1\r\nHost: ktls.example\r\n\r\n", "body": ""},
            {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {LENGTH}\r\n\r\n", "body": body_of(LENGTH)},
        )
    origin.start()

    expected = hashlib.sha256(body_of(LENGTH).encode()).hexdigest()
    rises = {}
    for enabled in (0, 1):
        ats = ats_factory.create(f"ts-ktls{enabled}", enable_tls=True, enable_cache=False)
        ats.add_default_ssl_files()
        # A system openssl.cnf can turn kTLS on for every SSL_CTX; Neither ATS nor curl reads one here.
        ats.set_environment("OPENSSL_CONF", os.devnull)
        ats.records.update({"proxy.config.ssl.ktls.enabled": enabled})
        ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
        ats.start()

        before = tx_sw()
        result = curl.run_script(
            ats,
            f"OPENSSL_CONF={os.devnull} {{curl_base}} --insecure --silent --max-time 10 --http1.1 --tlsv1.3 "
            f"--tls13-ciphers TLS_AES_128_GCM_SHA256 -H 'Host: ktls.example' https://127.0.0.1:{ats.https_port}/ktls{enabled}",
        )
        assert result.returncode == 0, result.output
        digest = hashlib.sha256(result.stdout.encode()).hexdigest()
        assert digest == expected, f"/ktls{enabled}: {len(result.stdout)} of {LENGTH} bytes"
        rises[enabled] = tx_sw() - before
        ats.stop()

    assert rises[0] == 0, f"TlsTxSw rose by {rises[0]} with kTLS off: curl, ATS or another socket in this namespace switched"
    assert rises[1] == 1, f"TlsTxSw rose by {rises[1]} with kTLS on: OpenSSL did not switch exactly ATS's one connection"
