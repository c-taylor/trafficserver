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
"""Origin for the write_msg_more tests: HTTP/1.1 on one port and HTTP/2 over TLS on another.

GET /<n> returns n offset-pattern bytes; POST returns the hex SHA-256 of the request body.
"""

import argparse
import hashlib
import socket
import socketserver
import ssl
import threading

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, RequestReceived, StreamEnded, StreamReset


def body_of(length: int) -> bytes:
    return "".join(f"{i:07x}\n" for i in range(0, length, 8))[:length].encode()


def respond(method: str, path: str, body: bytes) -> bytes:
    if method == "POST":
        return hashlib.sha256(body).hexdigest().encode()
    return body_of(int(path.lstrip("/").split("?")[0]))


class Http1Handler(socketserver.StreamRequestHandler):
    # Nagle would hold each write after the first until ATS's delayed ACK, pacing the response.
    disable_nagle_algorithm = True

    def handle(self) -> None:
        while True:
            line = self.rfile.readline()
            if not line.strip():
                return
            method, path, _ = line.decode().split(" ", 2)
            length = 0
            while True:
                header = self.rfile.readline().decode()
                if header in ("\r\n", "\n", ""):
                    break
                name, _, value = header.partition(":")
                if name.strip().lower() == "content-length":
                    length = int(value)
            body = self.rfile.read(length) if length else b""
            out = respond(method, path, body)
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nCache-Control: no-store\r\n\r\n" % len(out) + out)
            self.wfile.flush()


class ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve_h2(sock: ssl.SSLSocket) -> None:
    conn = H2Connection(config=H2Configuration(client_side=False, header_encoding="utf-8"))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    requests: dict[int, tuple[str, str, bytearray]] = {}
    pending: dict[int, bytes] = {}

    def send_pending() -> None:
        # As much of each response as the flow-control windows allow.
        for stream_id in list(pending):
            data = pending[stream_id]
            while data:
                size = min(len(data), conn.local_flow_control_window(stream_id), conn.max_outbound_frame_size)
                if size <= 0:
                    break
                conn.send_data(stream_id, data[:size], end_stream=size == len(data))
                data = data[size:]
            if data:
                pending[stream_id] = data
            else:
                del pending[stream_id]

    try:
        while True:
            data = sock.recv(65536)
            if not data:
                return
            for event in conn.receive_data(data):
                if isinstance(event, RequestReceived):
                    headers = dict(event.headers)
                    requests[event.stream_id] = (headers[":method"], headers[":path"], bytearray())
                elif isinstance(event, DataReceived):
                    requests[event.stream_id][2].extend(event.data)
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    method, path, body = requests.pop(event.stream_id)
                    out = respond(method, path, bytes(body))
                    conn.send_headers(event.stream_id, [(":status", "200"), ("content-length", str(len(out)))])
                    if out:
                        pending[event.stream_id] = out
                    else:
                        conn.end_stream(event.stream_id)
                elif isinstance(event, StreamReset):
                    requests.pop(event.stream_id, None)
                    pending.pop(event.stream_id, None)
                elif isinstance(event, ConnectionTerminated):
                    return
            send_pending()
            sock.sendall(conn.data_to_send())
    except (OSError, ssl.SSLError):
        return
    finally:
        sock.close()


def h2_listener(port: int, cert: str, key: str) -> socket.socket:
    listener = socket.create_server(("127.0.0.1", port))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["h2"])

    def accept() -> None:
        while True:
            raw, _ = listener.accept()
            # The TLS library writes each record separately: Nagle would hold all but the first until ATS's delayed ACK.
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                sock = context.wrap_socket(raw, server_side=True)
            except (OSError, ssl.SSLError):
                raw.close()
                continue
            threading.Thread(target=serve_h2, args=(sock,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return listener


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--h1-port", type=int, required=True)
    parser.add_argument("--h2-port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()

    h1 = ThreadingServer(("127.0.0.1", args.h1_port), Http1Handler)
    h2_listener(args.h2_port, args.cert, args.key)
    print("READY", flush=True)
    h1.serve_forever()


if __name__ == "__main__":
    main()
