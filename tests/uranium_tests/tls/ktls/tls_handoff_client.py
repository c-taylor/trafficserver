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
"""One keep-alive HTTP/1.1 GET on each of a run of TLS connections, optionally resuming the previous one's session and sending the
request in the same write as the client's Finished; one JSON report per connection on stdout."""

import argparse
import hashlib
import json
import socket
import ssl
import time

VERSIONS = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}


class Connection:
    """A TLS client over memory BIOs, so the test decides what each socket write carries."""

    def __init__(self, context: ssl.SSLContext, port: int, host: str, session: ssl.SSLSession | None, timeout: float) -> None:
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_hostname=host, session=session)
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)

    def flush(self) -> None:
        pending = self.outgoing.read()
        if pending:
            self.sock.sendall(pending)

    def receive(self) -> bool:
        """Feed one socket read to TLS; return False at EOF."""
        data = self.sock.recv(65536)
        if not data:
            return False
        self.incoming.write(data)
        return True

    def handshake(self) -> None:
        """Handshake, leaving the client's last flight unsent."""
        while True:
            try:
                self.tls.do_handshake()
                return
            except ssl.SSLWantReadError:
                self.flush()
                assert self.receive(), "EOF during the handshake"

    def read(self) -> bytes:
        """Decrypted bytes, reading the socket as needed; b"" at close_notify or EOF."""
        while True:
            try:
                return self.tls.read(65536)
            except ssl.SSLWantReadError:
                if not self.receive():
                    return b""
            except ssl.SSLZeroReturnError:
                return b""


def get(conn: Connection, path: str, host: str) -> tuple[int, bytes]:
    """Send a keep-alive GET for @a path and read its Content-Length response; return the status and body."""
    conn.tls.write(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    conn.flush()
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.read()
        assert chunk, f"the connection ended in the response headers: {data!r}"
        data += chunk
    head, body = data.split(b"\r\n\r\n", 1)
    lines = head.decode(errors="replace").split("\r\n")
    status = int(lines[0].split()[1])
    length = next(int(line.split(":", 1)[1]) for line in lines[1:] if line.lower().startswith("content-length:"))
    while len(body) < length:
        chunk = conn.read()
        assert chunk, f"the connection ended after {len(body)} of {length} body bytes"
        body += chunk
    assert len(body) == length, f"{len(body) - length} bytes past the body"
    return status, body


def end(conn: Connection, how: str) -> tuple[str, bool]:
    """End the connection: with "alert", send close_notify and read on until ATS closes; return how it ended and whether ATS's
    close_notify arrived."""
    if how == "none":
        return "", False
    try:
        conn.tls.unwrap()
    except ssl.SSLWantReadError:
        pass
    conn.flush()
    close_notify = False
    while True:
        try:
            data = conn.sock.recv(65536)
        except socket.timeout:
            return "timeout", close_notify
        except ConnectionResetError:
            return "reset", close_notify
        if not data:
            return "eof", close_notify
        conn.incoming.write(data)
        if close_notify:
            continue
        try:
            conn.tls.unwrap()
            close_notify = True
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError:
            return "tls_error", close_notify


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("path")
    parser.add_argument("--host", default="ktls.example")
    parser.add_argument("--tls", choices=VERSIONS, default="1.3")
    parser.add_argument("--connections", type=int, default=1)
    parser.add_argument("--resume", action="store_true", help="offer each connection the previous one's session")
    parser.add_argument("--coalesce", action="store_true", help="send the request in the same write as the client's Finished")
    parser.add_argument("--end", choices=("none", "alert"), default="none", help="close the socket, or send close_notify first")
    parser.add_argument("--timeout", type=float, default=20)
    args = parser.parse_args()

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = VERSIONS[args.tls]
    session = None
    for index in range(args.connections):
        conn = Connection(context, args.port, args.host, session if args.resume else None, args.timeout)
        conn.handshake()
        if not args.coalesce:
            conn.flush()
        status, body = get(conn, args.path, args.host)
        # A TLS 1.3 ticket arrives after the handshake, so the session is read after the response.
        session = conn.tls.session
        report = {
            "connection": index,
            "version": conn.tls.version(),
            "reused": conn.tls.session_reused,
            "has_ticket": session is not None and session.has_ticket,
            "peer_cert_len": len(conn.tls.getpeercert(binary_form=True) or b""),
            "status": status,
            "body_len": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        start = time.monotonic()
        report["ended"], report["close_notify"] = end(conn, args.end)
        report["seconds"] = round(time.monotonic() - start, 3)
        conn.sock.close()
        print(json.dumps(report), flush=True)


if __name__ == "__main__":
    main()
