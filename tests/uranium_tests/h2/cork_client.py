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
"""Request paths in turn, or together, on one HTTP/2 connection, plaintext or TLS, optionally pinging, resetting or abandoning
the first.

Prints key_N=value lines for request N and exits non-zero on an unexpected event.
"""

import argparse
import os
import socket
import ssl
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import (
    ConnectionTerminated,
    DataReceived,
    PingAckReceived,
    RemoteSettingsChanged,
    ResponseReceived,
    StreamEnded,
    StreamReset,
)
from h2.settings import SettingCodes

POLL_S = 0.02
WAIT_S = 20
DEFAULT_WINDOW = 65535  # RFC 9113: The connection window starts here whatever SETTINGS say.


def ms(start: float, end: float) -> str:
    return f"{(end - start) * 1000:.0f}"


def report(index: int, **values: object) -> None:
    for key, value in values.items():
        print(f"{key}_{index}={value}", flush=True)


class Client:
    def __init__(self, port: int, use_tls: bool, window: int) -> None:
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.scheme = "http"
        if use_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_alpn_protocols(["h2"])
            self.sock = context.wrap_socket(self.sock, server_hostname="drip.example")
            assert self.sock.selected_alpn_protocol() == "h2", f"ALPN selected {self.sock.selected_alpn_protocol()}"
            self.scheme = "https"
        self.conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
        self.conn.initiate_connection()
        if window:
            # Open both windows, so flow control never stops ATS.
            self.conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: window})
            self.conn.increment_flow_control_window(window - DEFAULT_WINDOW)
        self.flush()

    def flush(self) -> None:
        wire = self.conn.data_to_send()
        if wire:
            self.sock.sendall(wire)

    def receive(self) -> tuple[float, list]:
        """Read once: Return the time and events, or no events after POLL_S."""
        self.sock.settimeout(POLL_S)
        try:
            data = self.sock.recv(65535)
        except (socket.timeout, TimeoutError):
            return time.monotonic(), []
        assert data, "ATS closed the connection"
        return time.monotonic(), self.conn.receive_data(data)

    def linger(self, until: float, path: str = "") -> None:
        """Read and discard frames until the monotonic time until or, given path, until it exists."""
        while not (os.path.exists(path) if path else time.monotonic() >= until):
            assert not path or time.monotonic() < until, f"{path} never appeared"
            _, events = self.receive()
            for event in events:
                if isinstance(event, ConnectionTerminated):
                    raise AssertionError(f"unexpected GOAWAY: {event.error_code}")
                if isinstance(event, DataReceived):
                    self.conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            self.flush()

    def await_settings(self) -> None:
        """Read until ATS's SETTINGS arrive, so it has accepted the connection."""
        deadline = time.monotonic() + WAIT_S
        while True:
            assert time.monotonic() < deadline, "no SETTINGS from ATS"
            _, events = self.receive()
            self.flush()
            if any(isinstance(event, RemoteSettingsChanged) for event in events):
                return

    def wait_for_file(self, path: str, banner: str) -> None:
        """Print banner, then read frames until path exists, so ATS's writes never stall on this connection."""
        print(banner, flush=True)
        self.linger(time.monotonic() + WAIT_S, path)

    def fetch(
        self,
        index: int,
        path: str,
        ping_after: float,
        reset_after: float,
        linger: float,
        goaway_after: float,
        reset_bytes: int,
        stall_file: str,
    ) -> bool:
        """Request path and report on it; Return False once the connection is abandoned."""
        stream_id = self.conn.get_next_available_stream_id()
        requested_at = time.monotonic()
        self.conn.send_headers(
            stream_id,
            [(":method", "GET"), (":scheme", self.scheme), (":authority", "drip.example"), (":path", path)],
            end_stream=True,
        )
        self.flush()
        headers_at = first_data_at = ping_at = ack_at = ended_at = None
        received = 0
        while ended_at is None:
            now = time.monotonic()
            if headers_at is not None:
                if ping_after and ping_at is None and now - headers_at >= ping_after:
                    self.conn.ping(b"cork-png")
                    self.flush()
                    ping_at = time.monotonic()
                if reset_after and now - headers_at >= reset_after:
                    self.conn.reset_stream(stream_id, ErrorCodes.CANCEL)
                    self.flush()
                    report(index, reset_after_headers_ms=ms(headers_at, time.monotonic()), data_before_reset=received)
                    self.linger(headers_at + linger)
                    return True
                if goaway_after and now - headers_at >= goaway_after:
                    self.conn.close_connection()
                    self.flush()
                    self.sock.close()
                    report(index, goaway_after_headers_ms=ms(headers_at, time.monotonic()), data_before_goaway=received)
                    return False
            at, events = self.receive()
            for event in events:
                if isinstance(event, ConnectionTerminated):
                    raise AssertionError(f"unexpected GOAWAY: {event.error_code}")
                if isinstance(event, PingAckReceived):
                    ack_at = at
                elif isinstance(event, DataReceived):
                    self.conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    if event.stream_id == stream_id:
                        first_data_at = first_data_at or at
                        received += len(event.data)
                        if reset_bytes and received >= reset_bytes:
                            if stall_file:
                                # Stop reading, so ATS's socket fills and its last hand-off stays queued.
                                print("STALLED", flush=True)
                                deadline = time.monotonic() + WAIT_S
                                while not os.path.exists(stall_file):
                                    assert time.monotonic() < deadline, f"{stall_file} never appeared"
                                    time.sleep(POLL_S)
                            self.conn.reset_stream(stream_id, ErrorCodes.CANCEL)
                            self.flush()
                            report(index, reset_after_bytes=received)
                            return True
                elif getattr(event, "stream_id", None) != stream_id:
                    continue
                elif isinstance(event, ResponseReceived):
                    status = dict(event.headers).get(":status")
                    assert status == "200", f"stream {stream_id}: status {status}"
                    headers_at = at
                elif isinstance(event, StreamReset):
                    raise AssertionError(f"ATS reset stream {stream_id}: {event.error_code}")
                elif isinstance(event, StreamEnded):
                    ended_at = at
            self.flush()
        report(index, received=received, end_after_request_ms=ms(requested_at, ended_at))
        if first_data_at is not None:
            report(index, first_data_after_headers_ms=ms(headers_at, first_data_at))
        if ping_after:
            assert ping_at is not None and ack_at is not None, "the stream ended before the PING ACK"
            report(index, ping_sent_after_headers_ms=ms(headers_at, ping_at), ping_ack_after_headers_ms=ms(headers_at, ack_at))
        return True

    def fetch_together(self, paths: list[str]) -> None:
        """Request every path at once and report, per request, when its first DATA and its end arrive."""
        sent_at = time.monotonic()
        streams = {}
        for index, path in enumerate(paths, 1):
            stream_id = self.conn.get_next_available_stream_id()
            self.conn.send_headers(
                stream_id,
                [(":method", "GET"), (":scheme", self.scheme), (":authority", "drip.example"), (":path", path)],
                end_stream=True,
            )
            streams[stream_id] = {"index": index, "received": 0, "first_data_at": None, "ended_at": None}
        self.flush()
        while any(stream["ended_at"] is None for stream in streams.values()):
            at, events = self.receive()
            for event in events:
                if isinstance(event, ConnectionTerminated):
                    raise AssertionError(f"unexpected GOAWAY: {event.error_code}")
                stream = streams.get(getattr(event, "stream_id", None))
                if isinstance(event, DataReceived):
                    self.conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    if stream is not None:
                        stream["first_data_at"] = stream["first_data_at"] or at
                        stream["received"] += len(event.data)
                elif stream is None:
                    continue
                elif isinstance(event, StreamReset):
                    raise AssertionError(f"ATS reset stream {event.stream_id}: {event.error_code}")
                elif isinstance(event, StreamEnded):
                    stream["ended_at"] = at
            self.flush()
        for stream in streams.values():
            report(
                stream["index"],
                received=stream["received"],
                first_data_ms=ms(sent_at, stream["first_data_at"]),
                end_ms=ms(sent_at, stream["ended_at"]),
            )

    def close(self) -> None:
        self.conn.close_connection()
        self.flush()
        self.sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--path", action="append", help="request this path, in turn with any others (default /drip)")
    parser.add_argument(
        "--wait-file", help="before each request after the first, print WAITING and read frames until this file exists"
    )
    parser.add_argument(
        "--connect-wait-file", help="once ATS's SETTINGS arrive, print CONNECTED and read frames until this file exists"
    )
    parser.add_argument("--ping-after", type=float, default=0, help="send a PING this many seconds after the first headers")
    parser.add_argument("--reset-after", type=float, default=0, help="reset the first stream this many seconds after its headers")
    parser.add_argument("--linger", type=float, default=0, help="after the reset, read until this many seconds after the headers")
    parser.add_argument(
        "--goaway-after", type=float, default=0, help="send GOAWAY and close this many seconds after the first headers"
    )
    parser.add_argument("--together", action="store_true", help="request every path at once and report first DATA and end times")
    parser.add_argument("--reset-after-bytes", type=int, default=0, help="reset the first stream once this many bytes arrive")
    parser.add_argument("--stall-file", help="at --reset-after-bytes, print STALLED and stop reading until this file exists")
    parser.add_argument("--tls", action="store_true", help="connect with TLS and ALPN h2 instead of prior-knowledge h2c")
    parser.add_argument("--window", type=int, default=0, help="stream and connection receive window")
    args = parser.parse_args()
    client = Client(args.port, args.tls, args.window)
    if args.connect_wait_file:
        client.await_settings()
        client.wait_for_file(args.connect_wait_file, "CONNECTED")
    if args.together:
        client.fetch_together(args.path or ["/drip"])
        client.close()
        return
    for index, path in enumerate(args.path or ["/drip"], 1):
        if index > 1 and args.wait_file:
            client.wait_for_file(args.wait_file, "WAITING")
        first = index == 1
        if not client.fetch(
            index,
            path,
            args.ping_after if first else 0,
            args.reset_after if first else 0,
            args.linger,
            args.goaway_after if first else 0,
            args.reset_after_bytes if first else 0,
            args.stall_file,
        ):
            return
    client.close()


if __name__ == "__main__":
    main()
