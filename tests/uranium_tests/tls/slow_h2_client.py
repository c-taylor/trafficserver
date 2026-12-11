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
"""Fetch one object over TLS, reading slowly with a small receive buffer so TCP pushes back on ATS.

HTTP/2 opens the flow-control windows wide, so TCP rather than H2 throttles; --http1.1 fetches with HTTP/1.1 instead.
"""

import argparse
import hashlib
import socket
import ssl
import sys
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, StreamEnded, StreamReset
from h2.settings import SettingCodes

MAX_WINDOW = 2**31 - 1


def fetch_http1(sock: ssl.SSLSocket, args: argparse.Namespace) -> int:
    sock.sendall(f"GET {args.path} HTTP/1.1\r\nHost: {args.host}\r\nConnection: close\r\n\r\n".encode())
    response = bytearray()
    start = time.monotonic()
    while True:
        # Hold the read rate, so ATS fills the socket and its writes block.
        ahead = len(response) / args.rate - (time.monotonic() - start)
        if ahead > 0:
            time.sleep(ahead)
        data = sock.recv(16384)
        if not data:
            break
        response += data
    _, _, body = bytes(response).partition(b"\r\n\r\n")
    ok = len(body) == args.length and hashlib.sha256(body).hexdigest() == args.sha256
    print(f"received={len(body)} intact={int(ok)}")
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("path")
    parser.add_argument("--host", default="cork.example")
    parser.add_argument("--length", type=int, required=True, help="expected body length")
    parser.add_argument("--sha256", required=True, help="expected body SHA-256, hex")
    parser.add_argument("--rate", type=int, default=2_000_000, help="read rate in bytes per second")
    parser.add_argument("--rcvbuf", type=int, default=16384, help="SO_RCVBUF, set before connect")
    parser.add_argument("--http1.1", dest="http1", action="store_true", help="fetch with HTTP/1.1")
    args = parser.parse_args()

    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
    raw.settimeout(30)
    raw.connect(("127.0.0.1", args.port))
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["http/1.1"] if args.http1 else ["h2"])
    sock = context.wrap_socket(raw, server_hostname=args.host)
    if args.http1:
        return fetch_http1(sock, args)
    if sock.selected_alpn_protocol() != "h2":
        print(f"ALPN selected {sock.selected_alpn_protocol()}")
        return 1

    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    # Flow control never stops ATS: Stream and connection windows open to the maximum.
    conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: MAX_WINDOW})
    conn.increment_flow_control_window(MAX_WINDOW - 65535)
    conn.send_headers(
        1, [(":method", "GET"), (":scheme", "https"), (":authority", args.host), (":path", args.path)], end_stream=True
    )
    sock.sendall(conn.data_to_send())

    body = bytearray()
    start = time.monotonic()
    read = 0
    while True:
        # Hold the read rate, so ATS fills the socket and its writes block.
        ahead = read / args.rate - (time.monotonic() - start)
        if ahead > 0:
            time.sleep(ahead)
        data = sock.recv(16384)
        if not data:
            print("EOF before the end of the stream")
            return 1
        read += len(data)
        for event in conn.receive_data(data):
            if isinstance(event, DataReceived):
                body += event.data
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, (StreamReset, ConnectionTerminated)):
                print(f"stream ended abnormally: {event}")
                return 1
            elif isinstance(event, StreamEnded):
                ok = len(body) == args.length and hashlib.sha256(body).hexdigest() == args.sha256
                print(f"received={len(body)} intact={int(ok)}")
                return 0 if ok else 1
        wire = conn.data_to_send()
        if wire:
            sock.sendall(wire)


if __name__ == "__main__":
    sys.exit(main())
