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
"""Per-SNI kTLS: the sni.yaml ktls key overrides proxy.config.ssl.ktls.enabled for new connections, either way."""

import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
from pathlib import Path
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
    assert_clean,
    close_counters,
    library_tx,
    metric,
    sha256_of,
    skip_without_ktls,
    tls_library_is,
    tx_conf,
)
from uranium_tests.tls.openssl_ktls import libssl_has_ktls, openssl_release, ss_sees_ulp

pytestmark = LINUX_KTLS

OBJECTS = {"/small": 100, "/large": 1024 * 1024 + 123}
ON = f"on.{HOST}"
OFF = f"off.{HOST}"
UNSET = f"unset.{HOST}"
TUNNEL = f"tunnel.{HOST}"
# A wildcard ktls: false listed ahead of an exact ktls: true for one of its names: the first match wins.
WILD = f"*.wild.{HOST}"
WILD_EXACT = f"exact.wild.{HOST}"
# A matched entry that sets something else, but not ktls.
MATCHED = f"matched.{HOST}"
NAMES = (
    (ON, True),
    (OFF, False),
    (UNSET, None),
    (WILD_EXACT, False),
    (f"other.wild.{HOST}", False),
    (MATCHED, None),
    (None, None),  # No SNI
)
BY_REFERENCE = "proxy.config.http2.write_data_by_reference"
BY_REFERENCE_SESSIONS = "proxy.process.http2.data_by_reference_sessions"
MIN_PAYLOAD = 16384  # proxy.config.http2.write_data_by_reference_min_size, set below; shorter DATA payloads are copied
# Connections per fetch() whose body has DATA payloads of at least MIN_PAYLOAD.
REFERENCING = sum(1 for length in OBJECTS.values() if length >= MIN_PAYLOAD)
PROBED = r"kTLS TX:"  # The note each kernel probe logs
NAMED = r"kTLS for sni\.yaml ktls: true names: "
CORKED = NAMED + r"off while proxy\.config\.ssl\.server\.write_msg_more is set"
RECORD_SIZE_WARNING = r"kTLS needs proxy\.config\.ssl\.max_record_size 0, not "
SNI_LOADED = r"sni\.yaml finished loading"
SSL_LOADED = r"proxy\.config\.ssl\.server\.write_msg_more=\d for new connections"  # Logged by every SSL configuration load
CORK_BIO = r"cork BIO fd="  # Logged for each connection that gets the corking BIO
TLS_RECORD_CLIENT = Path(__file__).with_name("tls_record_client.py")


def sni_yaml(origin_port: int, on: bool | None = True, other_true: bool = True) -> str:
    """sni.yaml with ON's ktls set to @a on, or absent for None, OFF and MATCHED, and with @a other_true the entries that set
    ktls: true for other names: the wildcard pair, and a forward_route for TUNNEL.

    :param origin_port: The forward_route's destination port.
    :param on: ON's ktls.
    :param other_true: Whether to include the other ktls: true entries.
    """
    entries = [] if on is None else [f"- fqdn: {ON}\n  ktls: {str(on).lower()}\n"]
    entries += [f"- fqdn: {OFF}\n  ktls: false\n", f"- fqdn: {MATCHED}\n  http2: true\n"]
    if other_true:
        entries += [
            f"- fqdn: '{WILD}'\n  ktls: false\n",
            f"- fqdn: {WILD_EXACT}\n  ktls: true\n",
            f"- fqdn: {TUNNEL}\n  forward_route: 127.0.0.1:{origin_port}\n  ktls: true\n",
        ]
    return "sni:\n" + "".join(entries)


def skip_without_library_ktls(ats_factory: ATSFactory, traffic_server: Path) -> None:
    """Skip unless ATS links an OpenSSL 3 whose kTLS the library runs, which only an openssl CLI on the same libssl can confirm.

    :param ats_factory: Proxy factory.
    :param traffic_server: The traffic_server binary.
    """
    release = openssl_release(ats_factory.tls_library())
    if not tls_library_is(ats_factory, "OpenSSL") or release is None or release < (3, 0):
        pytest.skip("needs OpenSSL 3 or later, whose kTLS the library runs")
    if not libssl_has_ktls(traffic_server):
        pytest.skip(f"cannot confirm that traffic_server's {ats_factory.tls_library()!r} libssl was built with kTLS")


def start_sni_ats(
    ats_factory: ATSFactory,
    services: ServiceFactory,
    enabled: int,
    records: dict[str, object] | None = None,
    on: bool | None = True,
    other_true: bool = True,
    library: str = "BoringSSL",
    traffic_server: Path | None = None,
) -> tuple[ATS, int]:
    """Start ATS with proxy.config.ssl.ktls.enabled @a enabled, @a records and sni_yaml(@a on, @a other_true); return it and the
    origin port.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param enabled: proxy.config.ssl.ktls.enabled.
    :param records: Extra records.
    :param on: ON's ktls.
    :param other_true: Whether sni.yaml sets ktls: true for names other than ON.
    :param library: "BoringSSL" for ATS-managed kTLS, or "OpenSSL" for the library's.
    :param traffic_server: The traffic_server binary, needed for "OpenSSL".
    """
    if library == "OpenSSL":
        assert traffic_server is not None
        skip_without_library_ktls(ats_factory, traffic_server)
    elif not tls_library_is(ats_factory, library):
        pytest.skip(f"needs a {library} build")
    origin = services.origin("origin")
    add_objects(origin, OBJECTS)
    ats = ats_factory.create("ts", enable_tls=True)
    if library == "OpenSSL":
        # A system openssl.cnf can turn kTLS on for every SSL_CTX.
        ats.set_environment("OPENSSL_CONF", os.devnull)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.ssl.ktls.enabled": enabled,
            "proxy.config.http2.write_data_by_reference_min_size": MIN_PAYLOAD,
            "proxy.config.http.connect_ports": f"{ats.https_port} {origin.port}",
            **DEBUG_RECORDS,
            **(records or {}),
        }
    )
    # CONNECT for the forward_route; GET as well, or the remapped requests to the loopback origin are denied.
    ats.allow_private_connect(methods=("CONNECT", "GET"))
    ats.write_config_file("sni.yaml", sni_yaml(origin.port, on, other_true))
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    if library == "BoringSSL":
        skip_without_ktls(ats)
    return ats, origin.port


def fetch(ats: ATS, curl: Curl, name: str | None, options: str) -> int:
    """Fetch every object for server name @a name, or with no SNI for None, each on its own connection; return the number of
    connections.

    :param ats: A started Traffic Server.
    :param curl: Transport-aware client.
    :param name: The server name curl sends.
    :param options: curl options.
    """
    # curl sends no SNI for an IP address.
    target = f"--resolve {name}:{ats.https_port}:127.0.0.1 https://{name}" if name else "https://127.0.0.1"
    for path, length in OBJECTS.items():
        result = curl.run_for(
            ats, f"--insecure --silent --max-time 20 --tlsv1.3 {options} -H 'Host: {HOST}' {target}:{ats.https_port}{path}"
        )
        assert result.returncode == 0, f"{name}{path}: {result.output}\n{close_counters(ats)}"
        assert result.stdout == offset_body(length), f"{name}{path}: {len(result.stdout)} of {length} bytes, or corrupted"
    return len(OBJECTS)


def keep_alive(ats: ATS, name: str) -> http.client.HTTPSConnection:
    """A TLS 1.3 keep-alive connection to ATS for server name @a name.

    :param ats: A started Traffic Server.
    :param name: The server name to send.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    connection = http.client.HTTPSConnection("127.0.0.1", ats.https_port, context=context, timeout=20)
    connection.sock = context.wrap_socket(socket.create_connection(("127.0.0.1", ats.https_port), timeout=20), server_hostname=name)
    return connection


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


def count(ats: ATS, expression: str) -> int:
    """Lines of diags.log that match @a expression.

    :param ats: A started Traffic Server.
    :param expression: Regular expression.
    """
    return len(re.findall(expression, ats.diags_log.read_text(errors="replace")))


def reload_sni(ats: ATS, document: str) -> None:
    """Write @a document as sni.yaml, reload, and wait for sni.yaml to load.

    :param ats: A started Traffic Server.
    :param document: The new sni.yaml.
    """
    loads = count(ats, SNI_LOADED)
    path = ats.config_directory / "sni.yaml"
    before = path.stat().st_mtime
    path.write_text(document)
    # A new mtime, so the reload sees the change within the same second.
    mtime = max(time.time(), before + 1)
    os.utime(path, (mtime, mtime))
    result = ats.traffic_ctl("config", "reload")
    assert result.returncode == 0, result.output
    wait_for_file_lines(ats.diags_log, SNI_LOADED, loads + 1, timeout=30)


def set_live(ats: ATS, name: str, value: object) -> None:
    """Set a record live and wait for the SSL configuration load it triggers.

    :param ats: A started Traffic Server.
    :param name: A record whose change reloads the SSL configuration.
    :param value: The new value.
    """
    loads = len(debug_lines(ats, SSL_LOADED))
    result = ats.traffic_ctl("config", "set", name, str(value))
    assert result.returncode == 0, result.output
    wait_for_debug_lines(ats, SSL_LOADED, loads + 1, timeout=30)


@pytest.mark.parametrize("enabled", (0, 1))
def test_ktls_sni_override(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, enabled: int) -> None:
    """ktls: true switches and ktls: false never tries, whatever proxy.config.ssl.ktls.enabled says; the first matching entry
    decides, and a name without ktls, matched or not, or no SNI at all follows the record. Under write_data_by_reference 2, only
    the switched HTTP/2 sessions write DATA by reference.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param enabled: proxy.config.ssl.ktls.enabled.
    """
    ats, _ = start_sni_ats(ats_factory, services, enabled, {BY_REFERENCE: 2})
    # ktls: true alone makes the kernel worth probing.
    assert metric(ats, "cap.probed") == 1
    for name, ktls in NAMES:
        switches = bool(enabled) if ktls is None else ktls
        switched, disabled = metric(ats, "tx_switched"), metric(ats, "sni_disabled")
        sessions, deferred = metric(ats, BY_REFERENCE_SESSIONS), metric(ats, "switch_deferred")
        h2 = fetch(ats, curl, name, "--http2")
        connections = h2 + fetch(ats, curl, name, "--http1.1")
        state = f"{name} enabled={enabled}: {close_counters(ats)}"
        assert metric(ats, "tx_switched") - switched == (connections if switches else 0), state
        assert metric(ats, "sni_disabled") - disabled == (connections if ktls is False else 0), state
        # A deferred switch copies until it lands.
        referenced = metric(ats, BY_REFERENCE_SESSIONS) - sessions
        missed = metric(ats, "switch_deferred") - deferred
        referencing = h2 // len(OBJECTS) * REFERENCING
        assert (referencing - missed <= referenced <= referencing) if switches else referenced == 0, (
            f"{referenced} of {referencing}: {state}"
        )
    assert_clean(ats)


def test_ktls_sni_reload(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """A sni.yaml reload that turns ON's ktls off applies to new connections; a live switched connection stays on kTLS.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    ats, origin_port = start_sni_ats(ats_factory, services, 0)
    live = keep_alive(ats, ON)
    try:
        get(live, "/large")
        assert metric(ats, "tx_switched") == 1
        assert metric(ats, "tx_active") == 1

        reload_sni(ats, sni_yaml(origin_port, on=False))
        disabled = metric(ats, "sni_disabled")
        connections = fetch(ats, curl, ON, "--http2")
        assert metric(ats, "tx_switched") == 1, close_counters(ats)
        assert metric(ats, "sni_disabled") - disabled == connections

        # The same connection, still on kTLS, which the kernel reports for its socket where ss can see it.
        get(live, "/large")
        assert metric(ats, "tx_active") == 1
        if ss_sees_ulp():
            assert tx_conf(ats.https_port) == ["sw"]
    finally:
        live.close()
    assert_clean(ats)


def test_ktls_sni_reload_enables(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """With proxy.config.ssl.ktls.enabled 0, the reload that adds the first ktls: true name probes the kernel before the name goes
    live, so its next connection switches; removing the name probes nothing, and adding it back probes again.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    ats, origin_port = start_sni_ats(ats_factory, services, 0, on=None, other_true=False)
    assert metric(ats, "cap.probed") == 0
    assert count(ats, PROBED) == 0
    wait_for_debug_lines(ats, r"kernel not probed while kTLS is off", 1)

    reload_sni(ats, sni_yaml(origin_port, on=True, other_true=False))
    assert metric(ats, "cap.probed") == 1
    assert count(ats, PROBED) == 1
    assert count(ats, NAMED + "ATS") == 1
    connections = fetch(ats, curl, ON, "--http2")
    assert metric(ats, "tx_switched") == connections, close_counters(ats)

    reload_sni(ats, sni_yaml(origin_port, on=None, other_true=False))
    fetch(ats, curl, ON, "--http2")
    assert metric(ats, "tx_switched") == connections, close_counters(ats)
    assert count(ats, PROBED) == 1

    reload_sni(ats, sni_yaml(origin_port, on=True, other_true=False))
    assert count(ats, PROBED) == 2
    assert count(ats, NAMED + "ATS") == 2
    connections += fetch(ats, curl, ON, "--http2")
    assert metric(ats, "tx_switched") == connections, close_counters(ats)
    assert_clean(ats)


def test_ktls_sni_record_toggle(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Turning proxy.config.ssl.ktls.enabled off live keeps a ktls: true name switching, without probing again; an unset name
    follows the record.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    ats, _ = start_sni_ats(ats_factory, services, 1)
    wait_for_file_lines(ats.diags_log, PROBED, 1, timeout=10)
    set_live(ats, "proxy.config.ssl.ktls.enabled", 0)
    wait_for_file_lines(ats.diags_log, r"kTLS for new connections: off", 1, timeout=30)
    connections = fetch(ats, curl, ON, "--http2")
    fetch(ats, curl, UNSET, "--http2")
    assert metric(ats, "tx_switched") == connections, close_counters(ats)
    assert count(ats, PROBED) == 1
    assert_clean(ats)


def test_ktls_sni_tunnel(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """ktls: true on a forward_route leaves the tunnel on userspace TLS, intact.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    ats, _ = start_sni_ats(ats_factory, services, 1)
    connections = fetch(ats, curl, TUNNEL, "--http1.1")
    assert metric(ats, "tx_switched") == 0, close_counters(ats)
    assert metric(ats, "fallback_tunnel") == connections, close_counters(ats)
    assert metric(ats, "sni_disabled") == 0


@pytest.mark.parametrize("on", (True, None))
def test_ktls_sni_warnings(ats_factory: ATSFactory, services: ServiceFactory, on: bool | None) -> None:
    """With proxy.config.ssl.ktls.enabled 0, a ktls: true name brings the kTLS settings warnings and the mode it gets, once across
    reloads that keep it; without one, neither appears.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param on: ON's ktls: true, or absent.
    """
    max_record_size = 1000
    ats, origin_port = start_sni_ats(
        ats_factory, services, 0, {"proxy.config.ssl.max_record_size": max_record_size}, on=on, other_true=False
    )
    warning = RECORD_SIZE_WARNING + str(max_record_size)
    # An sni.yaml reload, and a reload from a record.
    reload_sni(ats, sni_yaml(origin_port, on, other_true=False) + "# reloaded\n")
    sni_loads = count(ats, SNI_LOADED)
    set_live(ats, "proxy.config.ssl.ktls.cork", 0)
    # The same reload then loads sni.yaml, whose kTLS update could warn again.
    wait_for_file_lines(ats.diags_log, SNI_LOADED, sni_loads + 1, timeout=30)
    expected = 1 if on else 0
    assert count(ats, warning) == expected
    assert count(ats, NAMED) == expected
    assert count(ats, NAMED + "ATS") == expected


@pytest.mark.parametrize("enabled", (0, 1))
def test_ktls_sni_library(
    procedural_context: ProceduralContext, ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, enabled: int
) -> None:
    """Under OpenSSL the SNI action sets or clears SSL_OP_ENABLE_KTLS before the keys exist: ktls: true runs the library's kTLS
    with proxy.config.ssl.ktls.enabled 0, and ktls: false stays in userspace with 1; an unset name follows the record. Each
    connection's handshake logs which.

    :param procedural_context: Runtime that locates traffic_server.
    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    :param enabled: proxy.config.ssl.ktls.enabled.
    """
    ats, _ = start_sni_ats(
        ats_factory, services, enabled, library="OpenSSL", traffic_server=procedural_context.runtime.ats_bin / "traffic_server"
    )
    wait_for_file_lines(ats.diags_log, NAMED + "TLS library", 1, timeout=10)
    for name, ktls in ((ON, True), (OFF, False), (UNSET, None)):
        on = bool(enabled) if ktls is None else ktls
        live = keep_alive(ats, name)
        try:
            port = get(live, "/large")
            assert library_tx(ats, port) == [int(on)], f"{name} enabled={enabled}"
            if ss_sees_ulp():
                assert tx_conf(ats.https_port) == (["sw"] if on else []), f"{name} enabled={enabled}"
        finally:
            live.close()
        fetch(ats, curl, name, "--http1.1")


@pytest.mark.parametrize(("enabled", "name"), ((0, ON), (1, OFF)))
def test_ktls_sni_library_corking(
    procedural_context: ProceduralContext, ats_factory: ATSFactory, services: ServiceFactory, enabled: int, name: str
) -> None:
    """Under OpenSSL with proxy.config.ssl.server.write_msg_more 1, the write BIO is chosen before the server name is known: with
    proxy.config.ssl.ktls.enabled 0, ktls: true gets the corking BIO and stays in userspace, with a warning; with 1, ktls: false
    gets no corking BIO. Both end intact with a close_notify alert.

    :param procedural_context: Runtime that locates traffic_server.
    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param enabled: proxy.config.ssl.ktls.enabled.
    :param name: The server name, whose ktls is the opposite of the record.
    """
    ats, _ = start_sni_ats(
        ats_factory,
        services,
        enabled,
        {"proxy.config.ssl.server.write_msg_more": 1},
        library="OpenSSL",
        traffic_server=procedural_context.runtime.ats_bin / "traffic_server",
    )
    corked = enabled == 0
    for path, length in OBJECTS.items():
        result = services.process(
            f"client{path.replace('/', '-')}",
            [sys.executable, TLS_RECORD_CLIENT, str(ats.https_port), path, "--close", "--sni", name],
        ).run(timeout=30)
        assert result.returncode == 0, result.output
        report = json.loads(result.stdout.strip().splitlines()[-1])
        summary = {key: value for key, value in report.items() if key != "records"}
        assert report["body_len"] == length, f"{path}: {summary}"
        assert report["sha256"] == sha256_of(length), f"{path}: body corrupted; {summary}"
        # A close_notify sent as data would end the body with two stray bytes and the connection with a bare EOF.
        assert report["ended"] == "close_notify", f"{path}: {summary}"
        assert report["after_close_notify"] == 0, f"{path}: bytes after close_notify: {summary}"
    live = keep_alive(ats, name)
    try:
        port = get(live, "/large")
        # The corking BIO does not report kTLS, and ktls: false leaves it off.
        assert library_tx(ats, port) == [0]
    finally:
        live.close()
    connections = len(OBJECTS) + 1
    assert len(debug_lines(ats, CORK_BIO)) == (connections if corked else 0)
    assert count(ats, CORKED) == (1 if corked else 0)


def test_ktls_sni_library_corking_live(
    procedural_context: ProceduralContext, ats_factory: ATSFactory, services: ServiceFactory
) -> None:
    """A live change of proxy.config.ssl.server.write_msg_more, which takes no SSL configuration load, re-evaluates the mode
    ktls: true names get under OpenSSL at once: setting it warns that they stay off and corks their new connections; clearing it
    notes the TLS library again.

    :param procedural_context: Runtime that locates traffic_server.
    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats, _ = start_sni_ats(
        ats_factory, services, 0, library="OpenSSL", traffic_server=procedural_context.runtime.ats_bin / "traffic_server"
    )
    library = NAMED + "TLS library"
    wait_for_file_lines(ats.diags_log, library, 1, timeout=10)
    assert count(ats, CORKED) == 0
    set_live(ats, "proxy.config.ssl.server.write_msg_more", 1)
    wait_for_file_lines(ats.diags_log, CORKED, 1, timeout=10)
    live = keep_alive(ats, ON)
    try:
        get(live, "/small")
    finally:
        live.close()
    assert len(debug_lines(ats, CORK_BIO)) == 1
    set_live(ats, "proxy.config.ssl.server.write_msg_more", 0)
    wait_for_file_lines(ats.diags_log, library, 2, timeout=10)
    assert count(ats, CORKED) == 1
