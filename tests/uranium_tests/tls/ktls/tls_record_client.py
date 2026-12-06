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
"""Fetch one HTTP/1.1 object over TLS 1.3 and log every raw record ATS sends, as JSON on stdout."""

import argparse
import hashlib
import json
import socket
import ssl
import struct
import time


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("path")
    parser.add_argument("--host", default="ktls.example")
    parser.add_argument("--sni", default="", help="server name to send; empty sends --host")
    parser.add_argument("--close", action="store_true", help="send Connection: close and wait for the end of the connection")
    parser.add_argument("--post", type=int, default=0, help="POST a body of this many bytes rather than GET")
    parser.add_argument("--after-wait", type=float, default=2, help="seconds to wait for EOF after close_notify")
    parser.add_argument("--rcvbuf", type=int, default=0, help="SO_RCVBUF, set before connect; 0 leaves the default")
    parser.add_argument("--rate", type=int, default=0, help="read rate in bytes per second; 0 reads as fast as possible")
    parser.add_argument("--stall", type=float, default=0, help="after the request, read nothing for this many seconds, then exit")
    parser.add_argument("--reset", action="store_true", help="end a stall with a reset (SO_LINGER 0)")
    args = parser.parse_args()

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=args.sni or args.host)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if args.rcvbuf:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
    sock.settimeout(20)
    sock.connect(("127.0.0.1", args.port))
    start = time.monotonic()
    received = 0
    raw = b""
    records = []
    handshake_done = False

    def pump() -> bool:
        nonlocal raw
        nonlocal received
        if args.rate:
            # Hold the read rate, so the sender's queues fill.
            ahead = received / args.rate - (time.monotonic() - start)
            if ahead > 0:
                time.sleep(ahead)
        data = sock.recv(16384 if args.rate else 65536)
        received += len(data)
        if not data:
            return False
        raw += data
        # Log whole records as they complete, then hand the bytes to the TLS stack.
        while len(raw) >= 5 and len(raw) >= 5 + int.from_bytes(raw[3:5], "big"):
            size = 5 + int.from_bytes(raw[3:5], "big")
            if handshake_done:
                records.append([raw[0], size, round((time.monotonic() - start) * 1000, 1)])
            incoming.write(raw[:size])
            raw = raw[size:]
        return True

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
            assert pump(), "EOF during the handshake"
    flush()
    handshake_done = True

    connection = "close" if args.close else "keep-alive"
    method, body = ("POST", b"p" * args.post) if args.post else ("GET", b"")
    length_header = f"Content-Length: {len(body)}\r\n" if args.post else ""
    tls.write(
        f"{method} {args.path} HTTP/1.1\r\nHost: {args.host}\r\nConnection: {connection}\r\n{length_header}\r\n".encode() + body
    )
    flush()
    requested = time.monotonic()
    if args.stall:
        print("stalled", flush=True)
        time.sleep(args.stall)
        if args.reset:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()
        print(json.dumps({"stalled": args.stall, "reset": args.reset}))
        return

    response = b""

    def drain() -> bool:
        """Decrypt every whole record received; return whether close_notify was among them."""
        nonlocal response
        while True:
            try:
                # One record per read; CPython returns b"" for close_notify rather than raising.
                chunk = tls.read(65536)
            except ssl.SSLWantReadError:
                return False
            except ssl.SSLZeroReturnError:
                return True
            if not chunk:
                return True
            response += chunk

    length = None
    ended = "complete"
    while True:
        if drain():
            ended = "close_notify"
            break
        if length is None and b"\r\n\r\n" in response:
            head = response.split(b"\r\n\r\n", 1)[0].decode()
            for line in head.split("\r\n")[1:]:
                name, _, value = line.partition(":")
                if name.strip().lower() == "content-length":
                    length = int(value)
        if length is not None and not args.close and len(response.split(b"\r\n\r\n", 1)[1]) >= length:
            break
        if not pump():
            ended = "close_notify" if drain() else "eof"
            break
        flush()
    close_notify_ms = round((time.monotonic() - requested) * 1000, 1) if ended == "close_notify" else None

    # Nothing may follow close_notify: count what does, up to EOF, without ending this side.
    after_close_notify = 0
    if ended == "close_notify":
        after_close_notify = incoming.pending + len(raw)
        sock.settimeout(args.after_wait)
        try:
            while data := sock.recv(65536):
                after_close_notify += len(data)
        except (socket.timeout, ConnectionError):
            pass

    body = response.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in response else b""
    print(
        json.dumps(
            {
                "records": records,
                "record_count": len(records),
                "record_bytes": sum(size for _, size, _ in records),
                "status": response.split(b"\r\n", 1)[0].decode(errors="replace"),
                "body_len": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
                "length": length,
                "ended": ended,
                "close_notify_ms": close_notify_ms,
                "after_close_notify": after_close_notify,
            }
        )
    )


if __name__ == "__main__":
    main()
