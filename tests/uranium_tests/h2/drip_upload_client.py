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
"""Send an HTTP/1.1 POST's headers, then the first part of its body, pause, send the rest, and print the status.

Prints first_sent_at=<CLOCK_MONOTONIC seconds> as it sends the first part, then status=<code>.
"""

import argparse
import socket
import time


def main(port: int, path: str, first: int, rest: int, lead: float, hold: float) -> None:
    """Upload the body in two parts and print first_sent_at=<s> and status=<code>.

    :param port: ATS's plaintext HTTP port.
    :param path: The request path.
    :param first: Bytes sent after the lead.
    :param rest: Bytes sent after the pause.
    :param lead: Seconds between the headers and the first part.
    :param hold: Seconds between the two parts.
    """
    head = f"POST {path} HTTP/1.1\r\nHost: drip.example\r\nContent-Length: {first + rest}\r\nConnection: close\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(head.encode())
        time.sleep(lead)
        print(f"first_sent_at={time.monotonic():.6f}", flush=True)
        sock.sendall(b"a" * first)
        time.sleep(hold)
        sock.sendall(b"b" * rest)
        response = b""
        while b"\r\n" not in response:
            data = sock.recv(65536)
            assert data, f"ATS closed the connection after {response!r}"
            response += data
    print(f"status={response.split(b' ', 2)[1].decode()}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--path", default="/upload")
    parser.add_argument("--first", type=int, default=1000, help="bytes sent after the lead")
    parser.add_argument("--rest", type=int, default=19000, help="bytes sent after the pause")
    parser.add_argument("--lead", type=float, default=1.0, help="seconds between the headers and the first part")
    parser.add_argument("--hold", type=float, default=2.0, help="seconds between the two parts")
    args = parser.parse_args()
    main(args.port, args.path, args.first, args.rest, args.lead, args.hold)
