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
"""Open HTTP/2 streams for a cached object and reset each at once, in bursts over several connections; report completion."""

import argparse
import contextlib
import socket
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import ConnectionTerminated
from h2.settings import SettingCodes


def burst(port: int, path: str, resets: int) -> None:
    """Open one connection and reset each of its streams as soon as it is requested.

    :param port: ATS's plaintext HTTP/2 port.
    :param path: The cached object's path.
    :param resets: Streams to open and reset.
    """
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.settimeout(10)
    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 1024 * 1024})
    conn.increment_flow_control_window(1024 * 1024 - 65535)
    sock.sendall(conn.data_to_send())
    for _ in range(resets):
        stream_id = conn.get_next_available_stream_id()
        conn.send_headers(
            stream_id, [(":method", "GET"), (":scheme", "http"), (":authority", "reset.example"), (":path", path)], end_stream=True
        )
        # Reset at once, while ATS may still be queuing the response's DATA.
        conn.reset_stream(stream_id, ErrorCodes.CANCEL)
        sock.sendall(conn.data_to_send())
        try:
            data = sock.recv(65535)
        except TimeoutError:
            continue
        if not data:
            break
        for event in conn.receive_data(data):
            if isinstance(event, ConnectionTerminated):
                # ATS closed, e.g. a rate limit: stop this connection.
                sock.close()
                return
    # ATS may already have closed the connection.
    with contextlib.suppress(OSError):
        conn.close_connection()
        sock.sendall(conn.data_to_send())
    sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--path", default="/small")
    parser.add_argument("--connections", type=int, default=4)
    parser.add_argument("--resets", type=int, default=100, help="resets per connection, kept under the per-minute limit")
    args = parser.parse_args()
    for _ in range(args.connections):
        burst(args.port, args.path, args.resets)
        time.sleep(0.05)
    print("done", flush=True)


if __name__ == "__main__":
    main()
