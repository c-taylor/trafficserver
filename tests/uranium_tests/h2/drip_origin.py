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
"""An HTTP/1.1 origin that sends a response body in two parts with a long pause between them.

Query parameters named like the options (first, rest, lead, hold, drip_bytes, drip_interval) override them per request.
"""

import argparse
import socket
import threading
import time
from urllib.parse import parse_qs, urlsplit

PARAMETERS = {"first": int, "rest": int, "lead": float, "hold": float, "drip_bytes": int, "drip_interval": float}


def send_first(conn: socket.socket, first: int, drip_bytes: int, drip_interval: float) -> None:
    """Send the first part, at once or in chunks.

    :param conn: The connection from ATS.
    :param first: Bytes in the first part.
    :param drip_bytes: Bytes per chunk, or 0 to send the part at once.
    :param drip_interval: Seconds between chunks.
    """
    if not drip_bytes:
        conn.sendall(b"a" * first)
        return
    for offset in range(0, first, drip_bytes):
        if offset:
            time.sleep(drip_interval)
        conn.sendall(b"a" * min(drip_bytes, first - offset))


def serve(conn: socket.socket, defaults: dict[str, object]) -> None:
    """Answer one request with the two-part body, its parameters taken from the query or the defaults.

    :param conn: The connection from ATS.
    :param defaults: Parameter values from the command line, keyed as PARAMETERS.
    """
    with conn:
        request = b""
        while b"\r\n\r\n" not in request:
            data = conn.recv(65536)
            if not data:
                return
            request += data
        query = parse_qs(urlsplit(request.split(b" ", 2)[1].decode()).query)
        params = {**defaults, **{name: PARAMETERS[name](values[-1]) for name, values in query.items() if name in PARAMETERS}}
        first, rest = params["first"], params["rest"]
        headers = f"HTTP/1.1 200 OK\r\nContent-Length: {first + rest}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        try:
            conn.sendall(headers.encode())
            time.sleep(params["lead"])
            send_first(conn, first, params["drip_bytes"], params["drip_interval"])
            time.sleep(params["hold"])
            conn.sendall(b"b" * rest)
        except (BrokenPipeError, ConnectionResetError):
            # ATS aborted the transfer, as when the client resets the stream.
            return


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--first", type=int, default=1000, help="bytes in the first part")
    parser.add_argument("--rest", type=int, default=19000, help="bytes in the second part")
    parser.add_argument("--lead", type=float, default=0.3, help="seconds between the headers and the first part")
    parser.add_argument("--hold", type=float, default=3.0, help="seconds between the two parts")
    parser.add_argument("--drip-bytes", type=int, default=0, help="send the first part in chunks of this many bytes")
    parser.add_argument("--drip-interval", type=float, default=0.005, help="seconds between the first part's chunks")
    args = parser.parse_args()
    defaults = {name: getattr(args, name) for name in PARAMETERS}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", args.port))
        listener.listen()
        while True:
            conn, _ = listener.accept()
            # Each chunk leaves at once rather than waiting for the previous one's ACK.
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=serve, args=(conn, defaults), daemon=True).start()


if __name__ == "__main__":
    main()
