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
"""Request one response over HTTP/2, plaintext or TLS, and report when its headers, first DATA, first part and end arrive.

With --bulk-path, request a second response on the same connection at the same time and report when it ends.
"""

import argparse
import socket
import ssl
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, ResponseReceived, SettingsAcknowledged, StreamEnded, StreamReset
from h2.settings import SettingCodes

DEFAULT_WINDOW = 65535  # RFC 9113: The connection window starts here whatever SETTINGS say.


def connect(port: int, use_tls: bool) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    if not use_tls:
        return sock
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2"])
    tls = context.wrap_socket(sock, server_hostname="drip.example")
    assert tls.selected_alpn_protocol() == "h2", f"ALPN selected {tls.selected_alpn_protocol()}"
    return tls


def set_initial_window(conn: H2Connection, sock: socket.socket, window: int) -> None:
    """Advertise SETTINGS_INITIAL_WINDOW_SIZE and wait for its ACK, so the stream opened next uses it on both sides."""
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


def main(args: argparse.Namespace) -> None:
    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    scheme = "https" if args.tls else "http"
    with connect(args.port, args.tls) as sock:
        conn.initiate_connection()
        if args.initial_window:
            set_initial_window(conn, sock, args.initial_window)
        if args.window:
            # Stream and connection windows; With --hold-window, credit returns only once a whole window has arrived.
            set_initial_window(conn, sock, args.window)
            if args.window > DEFAULT_WINDOW:
                conn.increment_flow_control_window(args.window - DEFAULT_WINDOW)
        conn.send_headers(
            1, [(":method", "GET"), (":scheme", scheme), (":authority", "drip.example"), (":path", args.path)], end_stream=True
        )
        if args.bulk_path:
            conn.send_headers(
                3,
                [(":method", "GET"), (":scheme", scheme), (":authority", "drip.example"), (":path", args.bulk_path)],
                end_stream=True,
            )
        sock.sendall(conn.data_to_send())
        headers_at = first_data_at = first_part_at = ended_at = bulk_ended_at = None
        received = bulk_received = held = window_updates = 0
        chunks_at: list[float] = []
        while True:
            data = sock.recv(65535)
            assert data, "ATS closed the connection"
            now = time.monotonic()
            for event in conn.receive_data(data):
                if isinstance(event, ConnectionTerminated):
                    raise AssertionError(f"unexpected GOAWAY: {event.error_code}")
                if isinstance(event, StreamReset):
                    raise AssertionError(f"stream {event.stream_id} reset: {event.error_code}")
                if isinstance(event, DataReceived):
                    if args.hold_window:
                        held += event.flow_controlled_length
                    else:
                        conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                if getattr(event, "stream_id", None) == 3:
                    if isinstance(event, DataReceived):
                        bulk_received += len(event.data)
                    elif isinstance(event, StreamEnded):
                        bulk_ended_at = now
                elif isinstance(event, ResponseReceived):
                    headers_at = now
                elif isinstance(event, DataReceived):
                    if first_data_at is None:
                        first_data_at = now
                    received += len(event.data)
                    if first_part_at is None and args.first and received >= args.first:
                        first_part_at = now
                    # Time each run of chunk bytes by the read that completes it.
                    while args.chunk and received >= args.chunk * (len(chunks_at) + 1):
                        chunks_at.append(now)
                elif isinstance(event, StreamEnded):
                    ended_at = now
            if args.hold_window and held >= args.window and ended_at is None:
                # ATS has used the whole window, so it is waiting for this credit.
                conn.increment_flow_control_window(held)
                conn.increment_flow_control_window(held, 1)
                held = 0
                window_updates += 1
            if ended_at is not None and (not args.bulk_path or bulk_ended_at is not None):
                print(f"received={received}")
                print(f"first_data_after_headers_ms={(first_data_at - headers_at) * 1000:.0f}")
                if first_part_at is not None:
                    print(f"first_part_after_headers_ms={(first_part_at - headers_at) * 1000:.0f}")
                print(f"end_after_headers_ms={(ended_at - headers_at) * 1000:.0f}")
                if args.chunk:
                    print("chunks_after_headers_ms=" + ",".join(f"{(at - headers_at) * 1000:.0f}" for at in chunks_at))
                if args.bulk_path:
                    print(f"bulk_received={bulk_received}")
                    print(f"bulk_end_after_headers_ms={(bulk_ended_at - headers_at) * 1000:.0f}")
                if args.hold_window:
                    print(f"window_updates={window_updates}")
                return
            wire = conn.data_to_send()
            if wire:
                sock.sendall(wire)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--tls", action="store_true", help="connect with TLS and ALPN h2 instead of prior-knowledge h2c")
    parser.add_argument("--first", type=int, default=0, help="also report when this many bytes have arrived")
    parser.add_argument("--initial-window", type=int, default=0, help="advertise this SETTINGS_INITIAL_WINDOW_SIZE first")
    parser.add_argument("--window", type=int, default=0, help="stream and connection receive window")
    parser.add_argument(
        "--hold-window", action="store_true", help="with --window, return credit only once a whole window has arrived"
    )
    parser.add_argument("--path", default="/drip", help="the response to time")
    parser.add_argument("--bulk-path", default="", help="request this too, on the same connection, and report when it ends")
    parser.add_argument("--chunk", type=int, default=0, help="report when each run of this many bytes completes")
    main(parser.parse_args())
