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
"""Shared helpers for the ATS-managed kTLS tests.

kTLS evidence comes from ATS's own counters (proxy.process.ssl.ktls.tx_switched counts the connections ATS moved), from the
library kTLS state ATS logs per connection under OpenSSL, and per socket from the kernel's TLS transmit state where ss can see it,
never from the namespace-wide /proc/net/tls_stat alone.
"""

import hashlib
import re
import socket
import struct
import sys
import time
import pytest
from tools.uranium.services import ATS, ATSFactory, OriginServer, debug_records, offset_body, wait_for_debug_lines
from uranium_tests.tls.openssl_ktls import TCP_ULP, kernel_has_ulp, tx_conf

PREFIX = "proxy.process.ssl.ktls."
HOST = "ktls.example"
# kTLS switch and close lines log under ssl, which also matches ssl.ktls and ssl_shutdown.
DEBUG_RECORDS = debug_records("ssl|http2_cs|net_write_more")
# Logged under OpenSSL at each inbound handshake: whether the library runs kTLS transmit; unlike ss, it needs no privilege.
LIBRARY_TX = re.compile(r"library kTLS tx=([01]) peer_port=\d+")
# Every kTLS test needs Linux and a kernel that can take the TLS ULP; the setsockopt loads tls.ko on demand.
LINUX_KTLS = pytest.mark.skipif(
    not sys.platform.startswith("linux") or not kernel_has_ulp(), reason="needs Linux with kernel TLS (CONFIG_TLS)"
)

CLOSE_COUNTERS = (
    "close_notify_sent",
    "close_notify_eagain",
    "close_with_queue",
    "close_forced",
    "close_drain_deferred",
    "close_drain_timeout_unsent",
    "close_drain_timeout_unacked",
    "close_drain_overflow",
    "close_drain_held",
)

__all__ = [
    "CLOSE_COUNTERS",
    "DEBUG_RECORDS",
    "HOST",
    "LINUX_KTLS",
    "MAX_RECORD_PAYLOAD",
    "PREFIX",
    "TCP_ULP",
    "add_objects",
    "assert_clean",
    "close_counters",
    "kernel_caps",
    "kernel_has_ulp",
    "library_tx",
    "metric",
    "sha256_of",
    "skip_without_ktls",
    "skip_without_test_fault",
    "tls_library_is",
    "tx_conf",
    "wait_for_ktls_metric",
]


def sha256_of(length: int) -> str:
    """SHA-256 of offset_body(@a length), in hex.

    :param length: Body length.
    """
    return hashlib.sha256(offset_body(length).encode()).hexdigest()


def add_objects(origin: OriginServer, objects: dict[str, int]) -> None:
    """Serve offset_body() objects, cacheable, for GETs to HOST.

    :param origin: The origin to configure.
    :param objects: Body length by path.
    """
    for path, length in objects.items():
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n", "body": ""},
            {
                "headers": f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nCache-Control: max-age=300\r\n\r\n",
                "body": offset_body(length),
            },
        )


def metric(ats: ATS, name: str) -> int:
    """Read one metric: a proxy.process.ssl.ktls one by its name after the prefix, or any by its full name.

    :param ats: A started Traffic Server.
    :param name: Counter name after the proxy.process.ssl.ktls prefix, or a full metric name.
    """
    full = name if name.startswith("proxy.") else PREFIX + name
    result = ats.traffic_ctl("metric", "get", full)
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


def wait_for_ktls_metric(ats: ATS, name: str, done, timeout: float = 10) -> int:
    """Wait until @a done holds for a metric's value; return the value.

    :param ats: A started Traffic Server.
    :param name: As for metric().
    :param done: Predicate on the value.
    :param timeout: Seconds.
    """
    deadline = time.monotonic() + timeout
    while not done(value := metric(ats, name)):
        assert time.monotonic() < deadline, f"{name}={value}: {close_counters(ats)}"
        time.sleep(0.05)
    return value


def close_counters(ats: ATS) -> str:
    """The kTLS close counters, for failure messages; a metric this build lacks reads n/a.

    :param ats: A started Traffic Server.
    """
    values = []
    for name in CLOSE_COUNTERS:
        result = ats.traffic_ctl("metric", "get", PREFIX + name)
        value = result.stdout.split()[-1] if result.returncode == 0 and result.stdout.split() else "n/a"
        values.append(f"{name}={value}")
    return " ".join(values)


def skip_without_ktls(ats: ATS) -> None:
    """Skip unless ATS-managed kTLS is built and the kernel can take the TLS ULP; fail if it is built but its cap metrics are
    missing, or its probe found no ULP where the kernel has one. ATS probes only once kTLS is enabled (cap.probed).

    :param ats: A started Traffic Server.
    """
    if not ats.has_feature("TS_HAS_ATS_KTLS"):
        # TLS libraries that cannot run kTLS either log this on start-up, which ATS.close() would fail.
        ats.allow_errors(r"kTLS configured but not supported by the TLS library")
        pytest.skip("ATS-managed kTLS not built (TS_HAS_ATS_KTLS)")
    probed = ats.traffic_ctl("metric", "get", PREFIX + "cap.probed")
    assert probed.returncode == 0 and probed.stdout.split(), f"ATS-managed kTLS is built but cap.probed is missing: {probed.output}"
    ulp = kernel_has_ulp()
    if not ulp:
        pytest.skip("the kernel has no TLS ULP (CONFIG_TLS)")
    if probed.stdout.split()[-1] == "1":
        assert metric(ats, "cap.ulp") == 1, "the kernel takes the TLS ULP but ATS's probe found none: cap.ulp is 0"


def skip_without_test_fault(ats: ATS) -> None:
    """Skip unless proxy.config.ssl.ktls.test_fault is registered, as in Debug builds only.

    :param ats: A started Traffic Server.
    """
    result = ats.traffic_ctl("config", "get", "proxy.config.ssl.ktls.test_fault")
    if result.returncode != 0:
        pytest.skip("proxy.config.ssl.ktls.test_fault needs a Debug build")


def assert_clean(ats: ATS, timeout: float = 10) -> None:
    """Happy-path invariants: no forced or unexplained close, and tx_active back to 0 once clients have gone.

    :param ats: A started Traffic Server.
    :param timeout: Seconds to wait for tx_active.
    """
    assert metric(ats, "close_forced") == 0, close_counters(ats)
    assert metric(ats, "close_unexpected_bssl_write") == 0, close_counters(ats)
    wait_for_ktls_metric(ats, "tx_active", lambda value: value == 0, timeout)


# linux/tls.h values, for a probe independent of ATS's.
SOL_TLS = 282
TLS_TX = 1
TLS_TX_MAX_PAYLOAD_LEN = 5
TLS_1_3_VERSION = 0x0304
MAX_RECORD_PAYLOAD = 16384
# TLS_CIPHER_* and the size of its tls12_crypto_info_* struct.
PROBE_CIPHERS = {"tx13_aes128": (51, 40), "tx13_aes256": (52, 56), "tx13_chacha": (54, 56)}


def kernel_caps() -> dict[str, int]:
    """Probe the kernel as ATS does, with zero keys on loopback pairs: the expected cap.tx13_*, cap.tx_rekey and
    cap.tx_max_payload gauges."""

    def tx(sock: socket.socket, cipher: int, size: int) -> None:
        sock.setsockopt(SOL_TLS, TLS_TX, struct.pack("=HH", TLS_1_3_VERSION, cipher) + bytes(size - 4))

    caps = {"tx_rekey": 0, "tx_max_payload": 0}
    for name, (cipher, size) in PROBE_CIPHERS.items():
        with socket.create_server(("127.0.0.1", 0)) as listener, socket.create_connection(listener.getsockname()) as a:
            b, _ = listener.accept()
            with b:
                try:
                    a.setsockopt(socket.IPPROTO_TCP, TCP_ULP, b"tls")
                    tx(a, cipher, size)
                    caps[name] = 1
                except OSError:
                    caps[name] = 0
                if name == "tx13_aes128" and caps[name]:
                    # A second TLS_TX is accepted only where the kernel can rekey.
                    try:
                        tx(a, cipher, size)
                        caps["tx_rekey"] = 1
                    except OSError:
                        pass
                    try:
                        a.setsockopt(SOL_TLS, TLS_TX_MAX_PAYLOAD_LEN, struct.pack("=H", MAX_RECORD_PAYLOAD))
                        caps["tx_max_payload"] = 1
                    except OSError:
                        pass
    return caps


def tls_library_is(ats: ATS | ATSFactory, library: str) -> bool:
    """Whether ATS was built with @a library: "BoringSSL", or "OpenSSL" proper, whose version string BoringSSL's imitates.

    :param ats: A Traffic Server, or its factory.
    :param library: "BoringSSL" or "OpenSSL".
    """
    version = ats.tls_library()
    if library == "OpenSSL":
        return version.startswith("OpenSSL") and "BoringSSL" not in version
    return library in version


def library_tx(ats: ATS, port: int) -> list[int]:
    """The library kTLS transmit state (0 or 1) that ATS logged under OpenSSL at the handshake of the connection from local port
    @a port.

    :param ats: A started Traffic Server with DEBUG_RECORDS.
    :param port: The client's local port.
    """
    lines = wait_for_debug_lines(ats, rf"library kTLS tx=[01] peer_port={port}\b", 1)
    return [int(LIBRARY_TX.search(line).group(1)) for line in lines]
