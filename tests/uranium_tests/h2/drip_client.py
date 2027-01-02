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
"""Request one response over plaintext HTTP/2 and report when its headers, first DATA and first part arrive."""

import argparse
import socket
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, ResponseReceived, SettingsAcknowledged, StreamEnded, StreamReset
from h2.settings import SettingCodes


def set_initial_window(conn: H2Connection, sock: socket.socket, window: int) -> None:
    """Advertise SETTINGS_INITIAL_WINDOW_SIZE and wait for its ACK, so the stream opened next uses it on both sides.

    :param conn: The client connection.
    :param sock: Its socket.
    :param window: The window, in bytes.
    """
    conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: window})
    sock.sendall(conn.data_to_send())
    while True:
        data = sock.recv(65535)
        assert data, "ATS closed the connection"
        events = conn.receive_data(data)
        wire = conn.data_to_send()
        if wire:
            sock.sendall(wire)
        for event in events:
            if isinstance(event, SettingsAcknowledged) and SettingCodes.INITIAL_WINDOW_SIZE in event.changed_settings:
                return


def main(port: int, first_part: int, initial_window: int) -> None:
    """Fetch /drip and print when its headers, first DATA and first part arrive.

    :param port: ATS's plaintext HTTP/2 port.
    :param first_part: Also report when this many bytes have arrived, or 0.
    :param initial_window: SETTINGS_INITIAL_WINDOW_SIZE to advertise first, in bytes, or 0 for the default.
    """
    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        conn.initiate_connection()
        if initial_window:
            set_initial_window(conn, sock, initial_window)
        conn.send_headers(
            1, [(":method", "GET"), (":scheme", "http"), (":authority", "drip.example"), (":path", "/drip")], end_stream=True
        )
        sock.sendall(conn.data_to_send())
        headers_at = first_data_at = first_part_at = None
        received = 0
        while True:
            data = sock.recv(65535)
            assert data, "ATS closed the connection"
            now = time.monotonic()
            for event in conn.receive_data(data):
                if isinstance(event, ResponseReceived):
                    headers_at = now
                elif isinstance(event, DataReceived):
                    if first_data_at is None:
                        first_data_at = now
                    received += len(event.data)
                    if first_part_at is None and first_part and received >= first_part:
                        first_part_at = now
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, ConnectionTerminated):
                    raise AssertionError(f"unexpected GOAWAY: {event.error_code}")
                elif isinstance(event, StreamReset):
                    raise AssertionError(f"stream {event.stream_id} reset: {event.error_code}")
                elif isinstance(event, StreamEnded):
                    print(f"received={received}")
                    print(f"first_data_after_headers_ms={(first_data_at - headers_at) * 1000:.0f}")
                    if first_part_at is not None:
                        print(f"first_part_after_headers_ms={(first_part_at - headers_at) * 1000:.0f}")
                    return
            wire = conn.data_to_send()
            if wire:
                sock.sendall(wire)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--first", type=int, default=0, help="also report when this many bytes have arrived")
    parser.add_argument("--initial-window", type=int, default=0, help="advertise this SETTINGS_INITIAL_WINDOW_SIZE first")
    args = parser.parse_args()
    main(args.port, args.first, args.initial_window)
