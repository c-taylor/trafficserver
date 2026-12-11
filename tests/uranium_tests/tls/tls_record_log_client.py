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
"""Fetch one object over TLS 1.3 with HTTP/1.1 or HTTP/2, decrypting record by record, and print each record ATS sent as JSON.

Each record is fed alone to the TLS stack, so its plaintext length is exact. For HTTP/2 the plaintext is also parsed into frames,
to tell which records carry DATA.
"""

import argparse
import hashlib
import json
import socket
import ssl
import sys
import time
from pathlib import Path

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, StreamEnded, StreamReset
from h2.settings import SettingCodes

MAX_WINDOW = 2**31 - 1
MAX_PLAINTEXT = 16384
# ATS gathers into a 16383-byte buffer, so a gathered full record is one byte short of the TLS maximum.
FULL_RECORD = 16383
H2_DATA = 0
H2_FRAME_HEADER = 9  # RFC 9113, Section 4.1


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
    context.set_alpn_protocols(["h2"] if args.http2 else ["http/1.1"])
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


def fetch_http2(reader: RecordReader, args: argparse.Namespace) -> tuple[bytes, str, bytes]:
    """Fetch over HTTP/2 with every window open; Return the body, how it ended, and all plaintext ATS sent."""
    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: MAX_WINDOW})
    conn.increment_flow_control_window(MAX_WINDOW - 65535)
    conn.send_headers(
        1, [(":method", "GET"), (":scheme", "https"), (":authority", args.host), (":path", args.path)], end_stream=True
    )
    reader.write(conn.data_to_send())
    body = bytearray()
    stream = b""
    while True:
        plain = reader.read()
        if plain is None:
            return bytes(body), "eof", stream
        stream += plain
        for event in conn.receive_data(plain):
            if isinstance(event, DataReceived):
                body += event.data
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, (StreamReset, ConnectionTerminated)):
                return bytes(body), f"abnormal: {event}", stream
            elif isinstance(event, StreamEnded):
                return bytes(body), "complete", stream
        wire = conn.data_to_send()
        if wire:
            reader.write(wire)


def data_frames(stream: bytes) -> list[tuple[int, int, int]]:
    """(frame start, payload start, payload end) of each DATA frame in the server's plaintext."""
    frames = []
    offset = 0
    while offset + H2_FRAME_HEADER <= len(stream):
        length = int.from_bytes(stream[offset : offset + 3], "big")
        if stream[offset + 3] == H2_DATA:
            frames.append((offset, offset + H2_FRAME_HEADER, offset + H2_FRAME_HEADER + length))
        offset += H2_FRAME_HEADER + length
    return frames


def h2_record_report(records: list[list], stream: bytes) -> dict:
    """Records of at most a frame header's plaintext bytes within the DATA span, and DATA payload bytes in full records."""
    frames = data_frames(stream)
    if not frames:
        return {"data_frames": 0}
    span = (frames[0][0], frames[-1][2])
    small = []
    data_bytes = sum(end - start for _, start, end in frames)
    in_full = 0
    offset = 0
    for index, (_, _, plain, _) in enumerate(records):
        first, last = offset, offset + plain
        offset = last
        if plain == 0:
            continue
        if plain <= H2_FRAME_HEADER and first < span[1] and last > span[0]:
            small.append([index, plain])
        if plain >= FULL_RECORD:
            in_full += sum(max(0, min(last, end) - max(first, start)) for _, start, end in frames)
    return {
        "data_frames": len(frames),
        "data_bytes": data_bytes,
        "data_bytes_in_full_records": in_full,
        "small_records_in_data": small,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("path")
    parser.add_argument("--host", default="record.example")
    parser.add_argument("--http2", action="store_true")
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
    if args.http2:
        assert args.wait_file is None, "--wait-file is HTTP/1.1 only"
        body, ended, stream = fetch_http2(reader, args)
        report.update(h2_record_report(reader.records, stream))
    else:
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
