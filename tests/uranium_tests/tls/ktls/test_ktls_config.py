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
"""proxy.config.ssl.ktls.enabled and proxy.config.ssl.ktls.ciphers: probing, reloads, warnings and the cap gauges."""

import http.client
import os
import re
import ssl
import pytest
from tools.uranium.services import (
    ATS,
    ATSFactory,
    Curl,
    ProceduralContext,
    ServiceFactory,
    debug_lines,
    offset_body,
    wait_for_debug_lines,
    wait_for_file_lines,
)
from uranium_tests.tls.ktls.ktls_helpers import (
    DEBUG_RECORDS,
    HOST,
    LINUX_KTLS,
    add_objects,
    close_counters,
    kernel_caps,
    library_tx,
    metric,
    skip_without_ktls,
    tls_library_is,
    tx_conf,
)
from uranium_tests.tls.openssl_ktls import libssl_has_ktls, openssl_release, ss_sees_ulp

pytestmark = LINUX_KTLS

OBJECTS = {"/small": 100, "/large": 1024 * 1024 + 123}
AES_128 = "TLS_AES_128_GCM_SHA256"
# Logged by every load of the SSL configuration.
SSL_LOAD = r"proxy\.config\.ssl\.server\.write_msg_more=\d for new connections"
CIPHER_WARNINGS = r"proxy\.config\.ssl\.ktls\.ciphers(: unknown cipher| names no)"


def start_ats(
    ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, object], environment: dict[str, str] | None = None
) -> ATS:
    """Start ATS with kTLS on, unless @a records says otherwise, serving OBJECTS from an origin.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param records: Extra records.
    :param environment: Extra environment for traffic_server.
    """
    origin = services.origin("origin")
    add_objects(origin, OBJECTS)
    ats = ats_factory.create("ts", enable_tls=True)
    for name, value in (environment or {}).items():
        ats.set_environment(name, value)
    ats.add_default_ssl_files()
    ats.records.update({"proxy.config.ssl.ktls.enabled": 1, **DEBUG_RECORDS, **records})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    return ats


def start_boringssl(ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, object]) -> ATS:
    """start_ats(), skipped unless ATS runs kTLS itself.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param records: Extra records.
    """
    if not tls_library_is(ats_factory, "BoringSSL"):
        pytest.skip("ATS-managed kTLS needs a BoringSSL build")
    ats = start_ats(ats_factory, services, records)
    skip_without_ktls(ats)
    return ats


def fetch(ats: ATS, curl: Curl, path: str, options: str = "--tlsv1.3 --http2") -> None:
    """Fetch @a path intact.

    :param ats: A started Traffic Server.
    :param curl: Transport-aware client.
    :param path: One of OBJECTS.
    :param options: curl options.
    """
    result = curl.run_for(
        ats, f"--insecure --silent --max-time 20 {options} -H 'Host: {HOST}' https://127.0.0.1:{ats.https_port}{path}"
    )
    assert result.returncode == 0 and result.stdout == offset_body(OBJECTS[path]), f"{result.output}\n{close_counters(ats)}"


def set_live(ats: ATS, name: str, value: object) -> None:
    """Set a record live and wait for the SSL configuration load it triggers.

    :param ats: A started Traffic Server.
    :param name: A record whose change reloads the SSL configuration.
    :param value: The new value.
    """
    loads = len(debug_lines(ats, SSL_LOAD))
    result = ats.traffic_ctl("config", "set", name, str(value))
    assert result.returncode == 0, result.output
    wait_for_debug_lines(ats, SSL_LOAD, loads + 1, timeout=30)


def set_ktls_enabled(ats: ATS, enabled: int, logged: str, count: int = 1) -> None:
    """Set proxy.config.ssl.ktls.enabled live and wait for the SSL reload to apply it.

    :param ats: A started Traffic Server.
    :param enabled: The new value.
    :param logged: The mode the reload logs.
    :param count: How many times the log must show that mode by then.
    """
    set_live(ats, "proxy.config.ssl.ktls.enabled", enabled)
    wait_for_file_lines(ats.diags_log, rf"kTLS for new connections: {logged}", count, timeout=30)


def keep_alive(ats: ATS) -> http.client.HTTPSConnection:
    """A TLS 1.3 keep-alive connection to ATS.

    :param ats: A started Traffic Server.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return http.client.HTTPSConnection("127.0.0.1", ats.https_port, context=context, timeout=20)


def get(connection: http.client.HTTPSConnection, path: str) -> int:
    """GET @a path intact on @a connection; return the connection's local port.

    :param connection: A keep-alive connection.
    :param path: One of OBJECTS.
    """
    connection.request("GET", path, headers={"Host": HOST})
    response = connection.getresponse()
    body = response.read().decode()
    assert response.status == 200 and body == offset_body(OBJECTS[path]), f"{response.status}, {len(body)} bytes"
    return connection.sock.getsockname()[1]


def test_ktls_capability_gauges(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """The cap gauges match an independent probe of the kernel, and the start-up log.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    """
    ats = start_boringssl(ats_factory, services, {})
    expected = kernel_caps()
    assert {name: metric(ats, f"cap.{name}") for name in expected} == expected
    assert metric(ats, "cap.ulp") == 1
    assert metric(ats, "cap.probed") == 1
    # Every kernel with the ULP closes an open record on a zero-length cmsg.
    assert metric(ats, "cap.cmsg_flush") == 1
    wait_for_file_lines(ats.diags_log, r"kTLS TX:.*; ulp=yes;", 1, timeout=10)
    wait_for_file_lines(ats.diags_log, r"kTLS for new connections: ATS", 1, timeout=10)


@pytest.mark.parametrize("protocol", ("--http1.1", "--http2"))
def test_ktls_disabled(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, protocol: str) -> None:
    """With proxy.config.ssl.ktls.enabled 0, nothing is probed, no connection switches and bodies arrive intact.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param protocol: curl protocol flag.
    """
    ats = start_boringssl(ats_factory, services, {"proxy.config.ssl.ktls.enabled": 0})
    for path in OBJECTS:
        fetch(ats, curl, path, f"--tlsv1.3 {protocol}")
    assert metric(ats, "tx_switched") == 0
    assert metric(ats, "cap.probed") == 0
    assert metric(ats, "cap.ulp") == 0
    wait_for_debug_lines(ats, r"kernel not probed while kTLS is off", 1)


def test_ktls_enable_reload(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Enabling kTLS at runtime probes the kernel and switches new connections.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    ats = start_boringssl(ats_factory, services, {"proxy.config.ssl.ktls.enabled": 0})
    fetch(ats, curl, "/large")
    assert metric(ats, "tx_switched") == 0
    assert metric(ats, "cap.probed") == 0
    set_ktls_enabled(ats, 1, "ATS")
    assert metric(ats, "cap.probed") == 1
    assert metric(ats, "cap.ulp") == 1
    for path in OBJECTS:
        fetch(ats, curl, path)
    assert metric(ats, "tx_switched") == len(OBJECTS)


def test_ktls_disable_reload_keeps_live_connection(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Disabling kTLS at runtime leaves new connections on BoringSSL and a switched keep-alive connection on kTLS, which the
    kernel reports for its socket.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    ats = start_boringssl(ats_factory, services, {})
    live = keep_alive(ats)
    try:
        port = get(live, "/large")
        assert metric(ats, "tx_switched") == 1
        assert metric(ats, "tx_active") == 1
        # Software kTLS transmit on ATS's socket, keys installed.
        if ss_sees_ulp():
            assert tx_conf(ats.https_port) == ["sw"]

        set_ktls_enabled(ats, 0, "off")
        fetch(ats, curl, "/small")
        assert metric(ats, "tx_switched") == 1

        # The same connection, still on kTLS.
        assert get(live, "/large") == port
        assert metric(ats, "tx_switched") == 1
        assert metric(ats, "tx_active") == 1
    finally:
        live.close()


@pytest.mark.parametrize(
    "ciphers, warning",
    (
        (f"{AES_128}:bogus", r"proxy\.config\.ssl\.ktls\.ciphers: unknown cipher 'bogus' ignored"),
        ("bogus", r"proxy\.config\.ssl\.ktls\.ciphers names no kTLS cipher"),
    ),
)
def test_ktls_cipher_warnings(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, ciphers: str, warning: str) -> None:
    """proxy.config.ssl.ktls.ciphers problems warn once per enable: at start-up, and again after a disable and enable. With no
    usable cipher kTLS is off.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param ciphers: proxy.config.ssl.ktls.ciphers.
    :param warning: The warning expected.
    """
    ats = start_boringssl(ats_factory, services, {"proxy.config.ssl.ktls.ciphers": ciphers})
    content = wait_for_file_lines(ats.diags_log, warning, 1, timeout=10)
    assert len(re.findall(warning, content)) == 1
    # The one allowed suite, whatever the client and BoringSSL prefer.
    options = f"--tlsv1.3 --tls13-ciphers {AES_128} --http2"
    fetch(ats, curl, "/small", options)
    usable = ciphers != "bogus"
    assert metric(ats, "tx_switched") == (1 if usable else 0)
    # The mode says ATS only where a configured cipher can switch.
    assert len(re.findall(r"kTLS for new connections: ATS", ats.diags_log.read_text(errors="replace"))) == (1 if usable else 0)
    set_live(ats, "proxy.config.ssl.ktls.enabled", 0)
    set_live(ats, "proxy.config.ssl.ktls.enabled", 1)
    content = wait_for_file_lines(ats.diags_log, warning, 2, timeout=10)
    assert len(re.findall(warning, content)) == 2


def test_ktls_ciphers_restart_only(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """proxy.config.ssl.ktls.ciphers is read at start-up only: a live change, even to a bogus list, neither warns nor stops
    AES-128-GCM connections switching.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    ats = start_boringssl(ats_factory, services, {"proxy.config.ssl.ktls.ciphers": AES_128})
    result = ats.traffic_ctl("config", "set", "proxy.config.ssl.ktls.ciphers", "bogus")
    assert result.returncode == 0, result.output
    # Disable and enable: each SSL configuration load re-reads the reloadable kTLS records, and the enable warns again.
    set_ktls_enabled(ats, 0, "off")
    set_ktls_enabled(ats, 1, "ATS", count=2)
    fetch(ats, curl, "/small", f"--tlsv1.3 --tls13-ciphers {AES_128} --http2")
    assert metric(ats, "tx_switched") == 1
    content = ats.diags_log.read_text(errors="replace")
    assert not re.search(CIPHER_WARNINGS, content), content[-2000:]


def test_ktls_library_enable_reload(
    procedural_context: ProceduralContext, ats_factory: ATSFactory, services: ServiceFactory, curl: Curl
) -> None:
    """Under OpenSSL kTLS belongs to the library: enabling it live logs "TLS library", and a new connection's socket then
    carries software kTLS transmit. Its writes still go through the library, so write_data_by_reference 2 copies DATA.

    :param procedural_context: Runtime that locates traffic_server.
    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    release = openssl_release(ats_factory.tls_library())
    if not tls_library_is(ats_factory, "OpenSSL") or release is None or release < (3, 0):
        pytest.skip("needs OpenSSL 3 or later, whose kTLS the library runs")
    if not libssl_has_ktls(procedural_context.runtime.ats_bin / "traffic_server"):
        pytest.skip(f"cannot confirm that traffic_server's {ats_factory.tls_library()!r} libssl was built with kTLS")
    # A system openssl.cnf can turn kTLS on for every SSL_CTX.
    ats = start_ats(
        ats_factory,
        services,
        {"proxy.config.ssl.ktls.enabled": 0, "proxy.config.http2.write_data_by_reference": 2},
        {"OPENSSL_CONF": os.devnull},
    )
    before = keep_alive(ats)
    try:
        port = get(before, "/small")
        assert library_tx(ats, port) == [0]
    finally:
        before.close()
    set_ktls_enabled(ats, 1, "TLS library")
    after = keep_alive(ats)
    try:
        port = get(after, "/large")
        assert library_tx(ats, port) == [1]
        if ss_sees_ulp():
            assert tx_conf(ats.https_port) == ["sw"]
        fetch(ats, curl, "/large")
    finally:
        after.close()
    assert metric(ats, "proxy.process.http2.data_by_reference_sessions") == 0
