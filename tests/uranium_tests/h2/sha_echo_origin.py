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
"""A TLS HTTP/2 origin that echoes the SHA-256 of each request body, keeping the connection open for reuse.

Prints one line per event: connection=N, request method path bytes=B sha=HEX, or aborted stream=S bytes=B.
"""

import argparse
import hashlib
import socket
import ssl
import threading

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, RequestReceived, StreamEnded, StreamReset


def serve(tls: ssl.SSLSocket, index: int) -> None:
    print(f"connection={index}", flush=True)
    conn = H2Connection(config=H2Configuration(client_side=False, header_encoding="utf-8"))
    conn.initiate_connection()
    tls.sendall(conn.data_to_send())
    headers: dict[int, dict[str, str]] = {}
    bodies: dict[int, hashlib._Hash] = {}
    counts: dict[int, int] = {}
    while True:
        try:
            data = tls.recv(65535)
        except (socket.timeout, TimeoutError):
            continue
        except (ConnectionResetError, ssl.SSLError):
            # ATS reset the connection, as after a client abort.
            return
        if not data:
            return
        for event in conn.receive_data(data):
            if isinstance(event, RequestReceived):
                headers[event.stream_id] = dict(event.headers)
                bodies[event.stream_id] = hashlib.sha256()
                counts[event.stream_id] = 0
            elif isinstance(event, DataReceived):
                bodies[event.stream_id].update(event.data)
                counts[event.stream_id] += len(event.data)
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, StreamReset):
                # ATS aborted the upload: Report what arrived, keep the connection.
                print(f"aborted stream={event.stream_id} bytes={counts.get(event.stream_id, 0)}", flush=True)
            elif isinstance(event, StreamEnded):
                hdr = headers[event.stream_id]
                digest = bodies[event.stream_id].hexdigest()
                print(f"request {hdr.get(':method')} {hdr.get(':path')} bytes={counts[event.stream_id]} sha={digest}", flush=True)
                conn.send_headers(event.stream_id, [(":status", "200"), ("content-length", str(len(digest)))])
                conn.send_data(event.stream_id, digest.encode(), end_stream=True)
            elif isinstance(event, ConnectionTerminated):
                return
        try:
            tls.sendall(conn.data_to_send())
        except (ConnectionResetError, ssl.SSLError):
            return


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("certificate")
    parser.add_argument("private_key")
    args = parser.parse_args()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.certificate, args.private_key)
    context.set_alpn_protocols(["h2"])

    index = 0
    with socket.create_server(("127.0.0.1", args.port)) as listener:
        while True:
            plain, _ = listener.accept()
            plain.settimeout(5)
            try:
                tls = context.wrap_socket(plain, server_side=True)
            except (ssl.SSLError, TimeoutError):
                plain.close()  # A readiness probe or an unfinished handshake.
                continue
            if tls.selected_alpn_protocol() != "h2":
                tls.close()
                continue
            tls.settimeout(0.2)
            index += 1
            threading.Thread(target=serve, args=(tls, index), daemon=True).start()


if __name__ == "__main__":
    main()
