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
"""Request paths in turn, or together, on one plaintext HTTP/2 connection, optionally pinging, resetting or abandoning the first.

Prints key_N=value lines for request N and exits non-zero on an unexpected event.
"""

import argparse
import os
import socket
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import ConnectionTerminated, DataReceived, Event, PingAckReceived, ResponseReceived, StreamEnded, StreamReset

POLL_S = 0.02


def ms(start: float, end: float) -> str:
    """Format the interval between two monotonic times as whole milliseconds.

    :param start: Start, in seconds.
    :param end: End, in seconds.
    """
    return f"{(end - start) * 1000:.0f}"


def report(index: int, **values: object) -> None:
    """Print each value as key_index=value.

    :param index: The request's 1-based position.
    :param values: The values to report, by key.
    """
    for key, value in values.items():
        print(f"{key}_{index}={value}", flush=True)


class Client:
    def __init__(self, port: int) -> None:
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
        self.conn.initiate_connection()
        self.flush()

    def flush(self) -> None:
        wire = self.conn.data_to_send()
        if wire:
            self.sock.sendall(wire)

    def receive(self) -> tuple[float, list[Event]]:
        """Read once: return the monotonic time, in seconds, and the events, or no events after POLL_S."""
        self.sock.settimeout(POLL_S)
        try:
            data = self.sock.recv(65535)
        except TimeoutError:
            return time.monotonic(), []
        assert data, "ATS closed the connection"
        return time.monotonic(), self.conn.receive_data(data)

    def linger(self, until: float) -> None:
        """Read and discard frames until the monotonic time until.

        :param until: Monotonic time, in seconds.
        """
        while time.monotonic() < until:
            _, events = self.receive()
            for event in events:
                if isinstance(event, ConnectionTerminated):
                    raise AssertionError(f"unexpected GOAWAY: {event.error_code}")
                if isinstance(event, DataReceived):
                    self.conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            self.flush()

    def fetch(self, index: int, path: str, ping_after: float, reset_after: float, linger: float, goaway_after: float) -> bool:
        """Request path and report on it; return False once the connection is abandoned.

        :param index: The request's 1-based position, used as the report key suffix.
        :param path: The request path.
        :param ping_after: Seconds after the headers to send a PING, or 0 for none.
        :param reset_after: Seconds after the headers to reset the stream, or 0 for none.
        :param linger: Seconds after the headers to keep reading once the stream is reset.
        :param goaway_after: Seconds after the headers to send GOAWAY and close, or 0 for none.
        """
        stream_id = self.conn.get_next_available_stream_id()
        requested_at = time.monotonic()
        self.conn.send_headers(
            stream_id, [(":method", "GET"), (":scheme", "http"), (":authority", "drip.example"), (":path", path)], end_stream=True
        )
        self.flush()
        headers_at = first_data_at = ping_at = ack_at = ended_at = None
        received = 0
        while ended_at is None:
            now = time.monotonic()
            if headers_at is not None:
                if ping_after and ping_at is None and now - headers_at >= ping_after:
                    self.conn.ping(b"flushpng")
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
        """Request every path at once and report, per request, when its first DATA and its end arrive.

        :param paths: The request paths.
        """
        sent_at = time.monotonic()
        streams = {}
        for index, path in enumerate(paths, 1):
            stream_id = self.conn.get_next_available_stream_id()
            self.conn.send_headers(
                stream_id,
                [(":method", "GET"), (":scheme", "http"), (":authority", "drip.example"), (":path", path)],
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


def wait_for_file(path: str) -> None:
    """Print WAITING, then wait up to 20 seconds for a file to appear.

    :param path: The file to wait for.
    """
    print("WAITING", flush=True)
    deadline = time.monotonic() + 20
    while not os.path.exists(path):
        assert time.monotonic() < deadline, f"{path} never appeared"
        time.sleep(0.05)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--path", action="append", help="request this path, in turn with any others (default /drip)")
    parser.add_argument("--wait-file", help="before each request after the first, print WAITING and wait for this file")
    parser.add_argument("--ping-after", type=float, default=0, help="send a PING this many seconds after the first headers")
    parser.add_argument("--reset-after", type=float, default=0, help="reset the first stream this many seconds after its headers")
    parser.add_argument("--linger", type=float, default=0, help="after the reset, read until this many seconds after the headers")
    parser.add_argument(
        "--goaway-after", type=float, default=0, help="send GOAWAY and close this many seconds after the first headers"
    )
    parser.add_argument("--together", action="store_true", help="request every path at once and report first DATA and end times")
    args = parser.parse_args()
    client = Client(args.port)
    if args.together:
        client.fetch_together(args.path or ["/drip"])
        client.close()
        return
    for index, path in enumerate(args.path or ["/drip"], 1):
        if index > 1 and args.wait_file:
            wait_for_file(args.wait_file)
        first = index == 1
        if not client.fetch(
            index,
            path,
            args.ping_after if first else 0,
            args.reset_after if first else 0,
            args.linger,
            args.goaway_after if first else 0,
        ):
            return
    client.close()


if __name__ == "__main__":
    main()
