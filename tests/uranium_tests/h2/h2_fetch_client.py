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
"""Run HTTP/2 request steps on one connection and check each body against its SHA-256.

Steps, run in order:
* par:/a=SHA,/b=SHA  fetch the paths on concurrent streams.
* get:/a=SHA         fetch one path.
* rst:/a             start a fetch, stall reading so frames queue in ATS, then send RST_STREAM.
* hold:/a=SHA,/b=SHA fetch the paths on concurrent streams; once each has DATA, stop reading, print HOLDING and resume
                     once --hold-file exists.
* wait:FILE          print WAITING and block until FILE exists.
* abort:/a           last: start a fetch, stall reading once DATA arrives so frames queue in ATS, then reset the connection.
"""

import argparse
import hashlib
import socket
import ssl
import struct
import sys
import time
from pathlib import Path

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import ConnectionTerminated, DataReceived, ResponseReceived, StreamEnded, StreamReset
from h2.settings import SettingCodes

WINDOW = 16 * 1024 * 1024
STALL_S = 0.5  # Time spent not reading, so ATS's socket and write buffer fill


class Client:
    def __init__(self, port: int, use_tls: bool, rcvbuf: int, authority: str) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if rcvbuf:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        sock.settimeout(20)
        sock.connect(("127.0.0.1", port))
        self.scheme = "http"
        if use_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_alpn_protocols(["h2"])
            sock = context.wrap_socket(sock, server_hostname=authority)
            assert sock.selected_alpn_protocol() == "h2", f"ALPN selected {sock.selected_alpn_protocol()}"
            self.scheme = "https"
        self.sock = sock
        self.authority = authority
        self.conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
        self.conn.initiate_connection()
        self.conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: WINDOW})
        self.conn.increment_flow_control_window(WINDOW - 65535)
        self.flush()
        self.bodies: dict[int, bytearray] = {}
        self.ended: set[int] = set()

    def flush(self) -> None:
        wire = self.conn.data_to_send()
        if wire:
            self.sock.sendall(wire)

    def request(self, path: str) -> int:
        stream_id = self.conn.get_next_available_stream_id()
        self.conn.send_headers(
            stream_id,
            [(":method", "GET"), (":scheme", self.scheme), (":authority", self.authority), (":path", path)],
            end_stream=True,
        )
        self.bodies[stream_id] = bytearray()
        self.flush()
        return stream_id

    def pump(self) -> None:
        data = self.sock.recv(65536)
        assert data, "ATS closed the connection"
        for event in self.conn.receive_data(data):
            if isinstance(event, ResponseReceived):
                status = dict(event.headers).get(":status")
                assert status == "200", f"stream {event.stream_id}: status {status}"
            elif isinstance(event, DataReceived):
                if event.stream_id in self.bodies:
                    self.bodies[event.stream_id] += event.data
                self.conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, StreamEnded):
                self.ended.add(event.stream_id)
            elif isinstance(event, StreamReset):
                self.ended.add(event.stream_id)
            elif isinstance(event, ConnectionTerminated):
                raise AssertionError(f"unexpected GOAWAY: {event.error_code}")
        self.flush()

    def fetch(self, targets: list[tuple[str, str]], hold: Path | None = None) -> None:
        streams = {self.request(path): (path, digest) for path, digest in targets}
        if hold is not None:
            while not all(self.bodies[s] or s in self.ended for s in streams):
                self.pump()
            # Stop reading, so frames from every stream queue in ATS.
            print("HOLDING", flush=True)
            wait_for(hold)
        while not all(s in self.ended for s in streams):
            self.pump()
        for stream_id, (path, digest) in streams.items():
            body = bytes(self.bodies.pop(stream_id))
            assert hashlib.sha256(body).hexdigest() == digest, f"{path} (stream {stream_id}): {len(body)} bytes, body corrupted"
            print(f"ok {path} stream={stream_id} bytes={len(body)}")

    def reset(self, path: str) -> None:
        stream_id = self.request(path)
        while len(self.bodies[stream_id]) == 0:
            self.pump()
        time.sleep(STALL_S)
        self.conn.reset_stream(stream_id, ErrorCodes.CANCEL)
        self.bodies.pop(stream_id)
        self.flush()
        print(f"reset {path} stream={stream_id}")

    def abort(self, path: str) -> None:
        stream_id = self.request(path)
        while len(self.bodies[stream_id]) == 0:
            self.pump()
        assert stream_id not in self.ended, f"{path}: the whole body arrived before the abort"
        time.sleep(STALL_S)
        received = len(self.bodies.pop(stream_id))
        # A zero linger time makes close() send RST.
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.sock.close()
        print(f"aborted {path} stream={stream_id} bytes={received}")


def wait_for(path: Path) -> None:
    deadline = time.monotonic() + 20
    while not path.exists():
        assert time.monotonic() < deadline, f"{path} never appeared"
        time.sleep(0.05)


def parse_targets(spec: str) -> list[tuple[str, str]]:
    return [tuple(item.split("=", 1)) for item in spec.split(",")]  # type: ignore[misc]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("port", type=int)
    parser.add_argument("steps", nargs="+")
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--rcvbuf", type=int, default=0, help="client SO_RCVBUF, small to make ATS queue frames")
    parser.add_argument("--hold-file", type=Path, help="hold: resume reading once this exists")
    parser.add_argument("--authority", default="byref.example", help="request :authority and TLS server name")
    args = parser.parse_args()
    client = Client(args.port, args.tls, args.rcvbuf, args.authority)
    for step in args.steps:
        kind, _, arg = step.partition(":")
        if kind == "par" or kind == "get":
            client.fetch(parse_targets(arg))
        elif kind == "hold":
            assert args.hold_file is not None, "hold: needs --hold-file"
            client.fetch(parse_targets(arg), hold=args.hold_file)
        elif kind == "rst":
            client.reset(arg)
        elif kind == "abort":
            client.abort(arg)
        elif kind == "wait":
            print("WAITING", flush=True)
            wait_for(Path(arg))
        else:
            sys.exit(f"unknown step {step}")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
