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
"""Handshake TLS 1.3, optionally send an HTTP/1.1 request, end the client side, and report how ATS ended, as JSON on stdout."""

import argparse
import json
import socket
import ssl
import time


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--host", default="ktls.example")
    parser.add_argument("--request", default="", help="path to GET with Connection: close before ending; empty sends none")
    parser.add_argument(
        "--end", choices=("alert", "fin", "none"), default="fin", help="close_notify, a FIN without one, or nothing"
    )
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--pause", type=float, default=0, help="seconds to wait after the handshake")
    args = parser.parse_args()

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=args.host)
    sock = socket.create_connection(("127.0.0.1", args.port), timeout=args.timeout)

    def flush() -> None:
        pending = outgoing.read()
        if pending:
            sock.sendall(pending)

    while True:
        try:
            tls.do_handshake()
            break
        except ssl.SSLWantReadError:
            flush()
            data = sock.recv(65536)
            assert data, "EOF during the handshake"
            incoming.write(data)
    flush()
    time.sleep(args.pause)

    if args.request:
        tls.write(f"GET {args.request} HTTP/1.1\r\nHost: {args.host}\r\nConnection: close\r\n\r\n".encode())
        flush()
    start = time.monotonic()
    if args.end == "alert":
        try:
            tls.unwrap()
        except ssl.SSLWantReadError:
            pass
        flush()
    elif args.end == "fin":
        sock.shutdown(socket.SHUT_WR)

    # Read until ATS closes, decrypting what can be.
    response = b""
    ended = "timeout"
    close_notify = False
    while True:
        try:
            data = sock.recv(65536)
        except socket.timeout:
            break
        except ConnectionResetError:
            ended = "reset"
            break
        if not data:
            ended = "eof"
            break
        incoming.write(data)
        while True:
            try:
                chunk = tls.read(65536)
            except ssl.SSLZeroReturnError:
                chunk = b""
            except ssl.SSLError:
                break
            if not chunk:
                close_notify = True
                break
            response += chunk
    print(
        json.dumps(
            {
                "ended": ended,
                "close_notify": close_notify,
                "seconds": round(time.monotonic() - start, 3),
                "response_len": len(response),
                "status": response.split(b"\r\n", 1)[0].decode(errors="replace"),
            }
        )
    )


if __name__ == "__main__":
    main()
