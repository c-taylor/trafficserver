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
"""kTLS KeyUpdate policy: a requested KeyUpdate forces a close; one not requested is only counted."""

import os
import select
import subprocess
import time
import pytest
from tools.uranium.services import ATSFactory, ServiceFactory, offset_body
from uranium_tests.tls.ktls.ktls_helpers import (
    DEBUG_RECORDS,
    HOST,
    LINUX_KTLS,
    add_objects,
    close_counters,
    metric,
    skip_without_ktls,
    tls_library_is,
)

pytestmark = LINUX_KTLS

LENGTH = 100000
REQUEST = f"GET /obj HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()
SSL_ERROR_SSL = "proxy.process.ssl.ssl_error_ssl"
EXPECTED = offset_body(LENGTH).encode()


def bodies(out: bytes) -> list[int]:
    """Body lengths, capped at LENGTH, of the responses in @a out; -1 for a body that is not the expected pattern."""
    lengths = []
    for part in out.split(b"HTTP/1.1 200")[1:]:
        if b"\r\n\r\n" not in part:
            lengths.append(0)
            continue
        # s_client's own messages may follow a body.
        body = part.split(b"\r\n\r\n", 1)[1][:LENGTH]
        lengths.append(len(body) if EXPECTED.startswith(body) else -1)
    return lengths


def read_until(proc: subprocess.Popen, out: bytes, done, timeout: float) -> tuple[bytes, bool]:
    """Read s_client's stdout until done(out) or EOF; return the output and whether EOF was seen."""
    fd = proc.stdout.fileno()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not done(out):
        ready, _, _ = select.select([fd], [], [], 0.1)
        if ready:
            chunk = os.read(fd, 65536)
            if not chunk:
                return out, True
            out += chunk
    return out, False


def key_update_between_requests(port: int, command: str) -> tuple[list[int], bool, bool]:
    """Two keep-alive GETs through openssl s_client, in its basic stdin mode, with @a command (K or k) between them.

    Return the body lengths, whether EOF was seen, and whether s_client had exited before the second GET.
    """
    proc = subprocess.Popen(
        ["openssl", "s_client", "-tls1_3", "-connect", f"127.0.0.1:{port}", "-servername", HOST],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write(REQUEST)
        proc.stdin.flush()
        out, _ = read_until(proc, b"", lambda o: bodies(o)[:1] == [LENGTH], 20)
        assert bodies(out)[:1] == [LENGTH], "the first response did not arrive"
        # K or k is a command only as the first byte of its own stdin read.
        proc.stdin.write(f"{command}\n".encode())
        proc.stdin.flush()
        time.sleep(0.3)
        closed_early = False
        try:
            proc.stdin.write(REQUEST)
            proc.stdin.flush()
        except BrokenPipeError:
            # A forced close ends s_client, so its stdin is gone.
            closed_early = True
        out, eof = read_until(proc, out, lambda o: bodies(o) == [LENGTH, LENGTH], 10)
        return bodies(out), eof, closed_early
    finally:
        proc.kill()
        proc.wait(timeout=10)
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass


@pytest.mark.parametrize("command", ("K", "k"))
def test_ktls_key_update(ats_factory: ATSFactory, services: ServiceFactory, command: str) -> None:
    """K (update requested) closes the connection before the second response, with nothing sent; k (not requested) leaves it
    served.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param command: s_client KeyUpdate command.
    """
    origin = services.origin("origin")
    add_objects(origin, {"/obj": LENGTH})
    ats = ats_factory.create("ts", enable_tls=True)
    if not tls_library_is(ats, "BoringSSL"):
        pytest.skip("ATS-managed kTLS needs a BoringSSL build")
    ats.add_default_ssl_files()
    ats.records.update({"proxy.config.ssl.ktls.enabled": 1, **DEBUG_RECORDS})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    skip_without_ktls(ats)

    ssl_errors = metric(ats, SSL_ERROR_SSL)
    lengths, eof, closed_early = key_update_between_requests(ats.https_port, command)
    state = f"lengths={lengths} eof={eof} closed_early={closed_early} {close_counters(ats)}"
    assert metric(ats, "tx_switched") == 1, state
    assert metric(ats, "peer_key_update") >= 1, state
    if command == "K":
        assert metric(ats, "peer_key_update_requested") >= 1, state
        assert metric(ats, "close_forced") == 1, state
        # A forced close sends nothing more.
        assert metric(ats, "close_notify_sent") == 0, state
        # Ended through the read error path, not counted as a TLS error.
        assert metric(ats, SSL_ERROR_SSL) == ssl_errors, state
        assert (eof or closed_early) and lengths == [LENGTH], f"expected a close before the second response: {state}"
    else:
        assert metric(ats, "peer_key_update_requested") == 0, state
        assert metric(ats, "close_forced") == 0, state
        assert not closed_early and lengths == [LENGTH, LENGTH], state
