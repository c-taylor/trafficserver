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
"""Fetch one object over HTTP/2 on TLS, then wait for ATS to end the connection; report close_notify or a ragged EOF."""

import argparse
import socket
import ssl

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, StreamEnded


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("path")
    args = parser.parse_args()

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2"])
    raw = socket.create_connection(("127.0.0.1", args.port), timeout=30)
    sock = context.wrap_socket(raw, server_hostname="ktls.example", suppress_ragged_eofs=False)
    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    conn.send_headers(
        1, [(":method", "GET"), (":scheme", "https"), (":authority", "ktls.example"), (":path", args.path)], end_stream=True
    )
    sock.sendall(conn.data_to_send())
    received = 0
    goaway = False
    ended = "open"
    while True:
        try:
            data = sock.recv(65536)
        except ssl.SSLEOFError:
            ended = "ragged"
            break
        if not data:
            ended = "close_notify"
            break
        for event in conn.receive_data(data):
            if isinstance(event, DataReceived):
                received += len(event.data)
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, ConnectionTerminated):
                goaway = True
            elif isinstance(event, StreamEnded):
                pass
        wire = conn.data_to_send()
        if wire:
            sock.sendall(wire)
    print(f"received={received} goaway={int(goaway)} ended={ended}")


if __name__ == "__main__":
    main()
