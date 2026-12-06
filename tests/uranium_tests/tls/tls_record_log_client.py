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
"""Fetch one object over TLS 1.3 with HTTP/1.1, decrypting record by record, and print each record ATS sent as JSON.

Each record is fed alone to the TLS stack, so its plaintext length is exact.
"""

import argparse
import hashlib
import json
import socket
import ssl
import sys
import time
from pathlib import Path

MAX_PLAINTEXT = 16384


class RecordReader:
    """Split the wire into TLS records and decrypt each alone, logging (type, wire length, plaintext length, ms)."""

    def __init__(self, sock: socket.socket, tls: ssl.SSLObject, incoming: ssl.MemoryBIO, outgoing: ssl.MemoryBIO) -> None:
        self.sock, self.tls, self.incoming, self.outgoing = sock, tls, incoming, outgoing
        self.raw = b""
        self.records: list[list] = []
        self.start = time.monotonic()
        self.close_notify_ms: float | None = None
        self.logging = False

    def flush(self) -> None:
        pending = self.outgoing.read()
        if pending:
            self.sock.sendall(pending)

    def handshake(self) -> None:
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.flush()
                data = self.sock.recv(65536)
                assert data, "EOF during the handshake"
                self.raw += data
                self._feed_handshake()
        self.flush()
        self.logging = True

    def _feed_handshake(self) -> None:
        # Hand whole records to the TLS stack; Handshake records are not logged.
        while len(self.raw) >= 5 and len(self.raw) >= 5 + int.from_bytes(self.raw[3:5], "big"):
            size = 5 + int.from_bytes(self.raw[3:5], "big")
            self.incoming.write(self.raw[:size])
            self.raw = self.raw[size:]

    def read(self) -> bytes | None:
        """Plaintext of the next whole records received; b"" if none completed; None at EOF or close_notify."""
        data = self.sock.recv(65536)
        if not data:
            return None
        self.raw += data
        plain = b""
        while len(self.raw) >= 5 and len(self.raw) >= 5 + int.from_bytes(self.raw[3:5], "big"):
            size = 5 + int.from_bytes(self.raw[3:5], "big")
            kind = self.raw[0]
            self.incoming.write(self.raw[:size])
            self.raw = self.raw[size:]
            chunk = b""
            closed = False
            while True:
                try:
                    part = self.tls.read(MAX_PLAINTEXT + 1)
                except ssl.SSLWantReadError:
                    break
                except ssl.SSLZeroReturnError:
                    closed = True
                    break
                if not part:
                    closed = True
                    break
                chunk += part
            now = round((time.monotonic() - self.start) * 1000, 1)
            self.records.append([kind, size, len(chunk), now])
            plain += chunk
            if closed:
                self.close_notify_ms = now
                return plain if plain else None
        return plain

    def write(self, data: bytes) -> None:
        self.tls.write(data)
        self.flush()


def connect(args: argparse.Namespace) -> RecordReader:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=args.host)
    sock = socket.create_connection(("127.0.0.1", args.port), timeout=20)
    reader = RecordReader(sock, tls, incoming, outgoing)
    reader.handshake()
    return reader


def fetch_http1(reader: RecordReader, args: argparse.Namespace) -> tuple[bytes, str]:
    connection = "close" if args.close else "keep-alive"
    reader.write(f"GET {args.path} HTTP/1.1\r\nHost: {args.host}\r\nConnection: {connection}\r\n\r\n".encode())
    response = b""
    length = None
    while True:
        plain = reader.read()
        if plain is None:
            break
        response += plain
        if length is None and b"\r\n\r\n" in response:
            for line in response.split(b"\r\n\r\n", 1)[0].decode().split("\r\n")[1:]:
                name, _, value = line.partition(":")
                if name.strip().lower() == "content-length":
                    length = int(value)
        if length is not None and not args.close and len(response.split(b"\r\n\r\n", 1)[1]) >= length:
            return response.split(b"\r\n\r\n", 1)[1], "complete"
    ended = "close_notify" if reader.close_notify_ms is not None else "eof"
    return (response.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in response else b""), ended


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("path")
    parser.add_argument("--host", default="record.example")
    parser.add_argument("--close", action="store_true", help="HTTP/1.1: send Connection: close and read to the end")
    parser.add_argument(
        "--wait-file",
        type=Path,
        help="after a first fetch, print WAITING, then fetch again on the same connection once this exists",
    )
    parser.add_argument("--wait-timeout", type=float, default=30, help="seconds to wait for --wait-file")
    args = parser.parse_args()

    reader = connect(args)
    report: dict = {}
    bodies = []
    if args.wait_file is not None:
        body, ended = fetch_http1(reader, args)
        assert ended == "complete", ended
        bodies.append(body)
        print("WAITING", flush=True)
        deadline = time.monotonic() + args.wait_timeout
        while not args.wait_file.exists():
            assert time.monotonic() < deadline, f"no {args.wait_file}"
            time.sleep(0.05)
    body, ended = fetch_http1(reader, args)
    bodies.append(body)
    data_records = [r for r in reader.records if r[2] > 0]
    report.update(
        {
            "records": reader.records,
            "plaintext_lengths": [r[2] for r in data_records],
            "last_data_ms": data_records[-1][3] if data_records else None,
            "close_notify_ms": reader.close_notify_ms,
            "body_len": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "fetches": [[len(b), hashlib.sha256(b).hexdigest()] for b in bodies],
            "ended": ended,
        }
    )
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
