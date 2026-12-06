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
"""kTLS hand-off: nothing BoringSSL holds at the switch is lost, through resumption, a request behind the client's Finished and a
large server flight."""

import json
import os
import subprocess
import sys
from pathlib import Path
import pytest
from tools.uranium.services import ATS, ATSFactory, ServiceFactory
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

LENGTH = 100000
CLIENT = Path(__file__).with_name("tls_handoff_client.py")


def start_ats(
    ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, object], certificate: tuple[Path, Path] | None = None
) -> ATS:
    """Start a BoringSSL ATS with kTLS on, serving /obj from an origin.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param records: Extra records.
    :param certificate: Server certificate and key in place of Uranium's default.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/obj": LENGTH})
    ats = ats_factory.create("ts", enable_tls=True)
    if not tls_library_is(ats, "BoringSSL"):
        pytest.skip("ATS-managed kTLS needs a BoringSSL build")
    if certificate is None:
        ats.add_default_ssl_files()
    else:
        ats.copy_to_ssl(*certificate)
        ats.set_ssl_multicert_yaml(
            {"ssl_multicert": [{"dest_ip": "*", "ssl_cert_name": certificate[0].name, "ssl_key_name": certificate[1].name}]}
        )
        records = {
            "proxy.config.ssl.server.cert.path": str(ats.ssl_directory),
            "proxy.config.ssl.server.private_key.path": str(ats.ssl_directory),
            **records,
        }
    ats.records.update({"proxy.config.ssl.ktls.enabled": 1, **DEBUG_RECORDS, **records})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    skip_without_ktls(ats)
    return ats


def run_client(services: ServiceFactory, ats: ATS, name: str, *args: str) -> list[dict]:
    """Run tls_handoff_client.py for /obj; return its per-connection reports, each with an intact body.

    :param services: Client factory.
    :param ats: A started Traffic Server.
    :param name: Unique process name.
    :param args: Client options.
    """
    result = services.process(name, [sys.executable, CLIENT, str(ats.https_port), "/obj", *args]).run(timeout=60)
    assert result.returncode == 0, f"{result.output}\n{close_counters(ats)}"
    reports = [json.loads(line) for line in result.stdout.strip().splitlines() if line.startswith("{")]
    for report in reports:
        assert report["status"] == 200 and report["body_len"] == LENGTH, f"{report} {close_counters(ats)}"
        assert report["sha256"] == sha256_of(LENGTH), f"body corrupted: {report}"
    return reports


@pytest.mark.parametrize("version", ("1.3", "1.2"))
@pytest.mark.parametrize("coalesce", (False, True), ids=("separate", "coalesced"))
def test_ktls_resumption(ats_factory: ATSFactory, services: ServiceFactory, version: str, coalesce: bool) -> None:
    """A full handshake, then two resumptions each from the previous connection's ticket: under TLS 1.3 every connection switches
    and its tickets arrive, so the pre-switch flush sent them; TLS 1.2, where the client's Finished also comes last on resumption,
    falls back. Coalesced, the request rides in the client's write of its Finished, so it is left in the rbio when the handshake
    completes and the switch happens.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param version: TLS version.
    :param coalesce: Send the request in the same write as the client's Finished.
    """
    ats = start_ats(ats_factory, services, {"proxy.config.ssl.server.session_ticket.enable": 1})
    args = ["--connections", "3", "--resume", "--tls", version] + (["--coalesce"] if coalesce else [])
    reports = run_client(services, ats, "resume-client", *args)
    state = f"{reports} {close_counters(ats)}"
    assert len(reports) == 3, state
    for index, report in enumerate(reports):
        assert report["version"] == f"TLSv{version}", state
        assert report["reused"] == (index > 0), state
        assert report["has_ticket"], state
    if version == "1.3":
        assert metric(ats, "tx_switched") == 3, state
    else:
        assert metric(ats, "tx_switched") == 0, state
        assert metric(ats, "fallback_version") == 3, state
    assert_clean(ats)


def large_certificate(directory: Path) -> tuple[Path, Path]:
    """A self-signed certificate for ktls.example, padded past 48 KiB with random names, and its key.

    :param directory: Where to write them.
    """
    names = [f"DNS.1 = {HOST}"] + [f"DNS.{i} = {os.urandom(16).hex()}.pad.{HOST}" for i in range(2, 1002)]
    config = directory / "large.cnf"
    config.write_text(
        f"[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = ext\n[dn]\nCN = {HOST}\n"
        "[ext]\nsubjectAltName = @names\n[names]\n" + "\n".join(names) + "\n"
    )
    cert, key = directory / "large.pem", directory / "large.key"
    command = ["openssl", "req", "-x509", "-new", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", str(config)]
    subprocess.run([*command, "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True, timeout=30)
    der = subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-outform", "DER"], check=True, capture_output=True, timeout=30
    ).stdout
    assert len(der) > 48 * 1024, f"the certificate is only {len(der)} bytes"
    return cert, key


@pytest.mark.parametrize("write_msg_more", (0, 1))
@pytest.mark.parametrize("send_buffer", (0, 8192), ids=("default-sndbuf", "small-sndbuf"))
def test_ktls_large_flight(
    ats_factory: ATSFactory, services: ServiceFactory, tmp_path: Path, write_msg_more: int, send_buffer: int
) -> None:
    """A server flight past 48 KiB, through the socket or corking BIO and, with a small send buffer, over WANT_WRITE retries,
    completes before the switch: every connection switches, a resumption follows, and bodies arrive intact.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param tmp_path: Directory for the certificate.
    :param write_msg_more: proxy.config.ssl.server.write_msg_more.
    :param send_buffer: proxy.config.net.sock_send_buffer_size_in; 0 leaves the kernel's.
    """
    ats = start_ats(
        ats_factory,
        services,
        {"proxy.config.ssl.server.write_msg_more": write_msg_more, "proxy.config.net.sock_send_buffer_size_in": send_buffer},
        large_certificate(tmp_path),
    )
    reports = run_client(services, ats, "large-flight-client", "--connections", "2", "--resume")
    state = f"{reports} {close_counters(ats)}"
    assert len(reports) == 2, state
    assert reports[0]["peer_cert_len"] > 48 * 1024 and not reports[0]["reused"], state
    assert reports[1]["reused"], state
    assert metric(ats, "tx_switched") == 2, state
    assert_clean(ats)


def test_ktls_peer_close_notify(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A client close_notify after a keep-alive response ends the connection cleanly: BoringSSL reads it and writes nothing, so
    nothing is forced, and ATS answers with its own close_notify from the kernel.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_ats(ats_factory, services, {})
    reports = run_client(services, ats, "close-notify-client", "--end", "alert")
    state = f"{reports} {close_counters(ats)}"
    assert len(reports) == 1, state
    assert reports[0]["close_notify"] and reports[0]["ended"] in ("eof", "reset") and reports[0]["seconds"] < 5, state
    assert metric(ats, "tx_switched") == 1, state
    assert metric(ats, "close_notify_sent") == 1, state
    assert_clean(ats)
