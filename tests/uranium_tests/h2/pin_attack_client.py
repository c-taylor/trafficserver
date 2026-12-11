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
"""Make ATS queue small DATA frames from many streams, each on its own object, then stop reading; resume and check the bodies.

With SETTINGS_INITIAL_WINDOW_SIZE --window, the client opens a stream per path, grants each stream --window bytes --rounds
times without reading, prints STALLED and waits for --resume-file. It then opens every window, reads every body and checks it
against its SHA-256, prints IDLE with the connection still open, and closes once --exit-file exists.
"""

import argparse
import hashlib
import socket
import time
from pathlib import Path

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, ResponseReceived, StreamEnded, StreamReset
from h2.settings import SettingCodes

MAX_WINDOW = 2**31 - 1
INITIAL_WINDOW = 65535  # RFC 9113, Section 6.9.2: until the peer acknowledges SETTINGS


def wait_for(path: Path, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists():
        assert time.monotonic() < deadline, f"{path} never appeared"
        time.sleep(0.05)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("port", type=int)
    parser.add_argument("targets", help="/a=SHA,/b=SHA: One stream per path")
    parser.add_argument("--host", default="attack.example")
    parser.add_argument("--window", type=int, required=True, help="SETTINGS_INITIAL_WINDOW_SIZE and each grant")
    parser.add_argument("--rounds", type=int, required=True, help="grants per stream while not reading")
    parser.add_argument("--rcvbuf", type=int, required=True, help="client SO_RCVBUF")
    parser.add_argument("--resume-file", type=Path, required=True)
    parser.add_argument("--exit-file", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=30, help="seconds to wait for each file")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
    sock.settimeout(args.timeout)
    sock.connect(("127.0.0.1", args.port))
    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: args.window})
    conn.increment_flow_control_window(MAX_WINDOW - INITIAL_WINDOW)
    targets = dict(item.split("=", 1) for item in args.targets.split(","))
    streams: dict[int, str] = {}
    for path in targets:
        stream_id = conn.get_next_available_stream_id()
        conn.send_headers(
            stream_id, [(":method", "GET"), (":scheme", "http"), (":authority", args.host), (":path", path)], end_stream=True
        )
        streams[stream_id] = path
    sock.sendall(conn.data_to_send())

    # Each grant lets ATS send one small frame per stream; unread, they fill the socket buffers and then ATS's write buffer.
    for _ in range(args.rounds):
        for stream_id in streams:
            conn.increment_flow_control_window(args.window, stream_id)
        sock.sendall(conn.data_to_send())
    print("STALLED", flush=True)
    wait_for(args.resume_file, args.timeout)

    # Nothing read yet, so h2 still counts each stream's window from INITIAL_WINDOW.
    opened = MAX_WINDOW - INITIAL_WINDOW - args.rounds * args.window
    for stream_id in streams:
        conn.increment_flow_control_window(opened, stream_id)
    sock.sendall(conn.data_to_send())
    bodies = {stream_id: bytearray() for stream_id in streams}
    ended: set[int] = set()
    while len(ended) < len(streams):
        data = sock.recv(65536)
        assert data, "ATS closed the connection"
        for event in conn.receive_data(data):
            if isinstance(event, ResponseReceived):
                status = dict(event.headers).get(":status")
                assert status == "200", f"stream {event.stream_id}: status {status}"
            elif isinstance(event, DataReceived):
                bodies[event.stream_id] += event.data
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, StreamEnded):
                ended.add(event.stream_id)
            elif isinstance(event, (StreamReset, ConnectionTerminated)):
                raise AssertionError(f"unexpected {event}")
        sock.sendall(conn.data_to_send())
    for stream_id, path in streams.items():
        body = bytes(bodies[stream_id])
        assert hashlib.sha256(body).hexdigest() == targets[path], f"{path} (stream {stream_id}): {len(body)} bytes, body corrupted"
        print(f"ok {path} stream={stream_id} bytes={len(body)}", flush=True)

    print("IDLE", flush=True)
    wait_for(args.exit_file, args.timeout)
    conn.close_connection()
    sock.sendall(conn.data_to_send())
    sock.close()


if __name__ == "__main__":
    main()
