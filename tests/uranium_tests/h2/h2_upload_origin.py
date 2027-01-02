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
"""A TLS HTTP/2 origin that reports when ATS acknowledges its SETTINGS and each request's first DATA arrives.

Answers each request once its body ends, having printed settings_acked_at=<s> first_data_at=<s> received=<bytes>, the times
in CLOCK_MONOTONIC seconds; settings_acked_at is inf if ATS has not acknowledged.
"""

import argparse
import socket
import ssl
import threading
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, RequestReceived, SettingsAcknowledged, StreamEnded


def serve(tls_socket: ssl.SSLSocket) -> None:
    """Serve one HTTP/2 connection from ATS until it closes.

    :param tls_socket: The connection, with HTTP/2 negotiated.
    """
    conn = H2Connection(config=H2Configuration(client_side=False, header_encoding="utf-8"))
    conn.initiate_connection()
    tls_socket.sendall(conn.data_to_send())
    settings_acked_at = float("inf")
    first_data_at: dict[int, float] = {}
    received: dict[int, int] = {}
    with tls_socket:
        while True:
            try:
                data = tls_socket.recv(65535)
            except (ssl.SSLError, OSError):
                return
            if not data:
                return
            now = time.monotonic()
            for event in conn.receive_data(data):
                if isinstance(event, SettingsAcknowledged):
                    settings_acked_at = min(settings_acked_at, now)
                elif isinstance(event, RequestReceived):
                    received[event.stream_id] = 0
                elif isinstance(event, DataReceived):
                    first_data_at.setdefault(event.stream_id, now)
                    received[event.stream_id] += len(event.data)
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    stream_id = event.stream_id
                    print(
                        f"settings_acked_at={settings_acked_at:.6f} first_data_at={first_data_at.get(stream_id, now):.6f} "
                        f"received={received[stream_id]}",
                        flush=True,
                    )
                    conn.send_headers(stream_id, [(":status", "200"), ("content-length", "2")])
                    conn.send_data(stream_id, b"ok", end_stream=True)
                elif isinstance(event, ConnectionTerminated):
                    return
            wire = conn.data_to_send()
            if wire:
                tls_socket.sendall(wire)


def main() -> None:
    """Accept connections from ATS until killed, serving each on its own thread."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("certificate")
    parser.add_argument("private_key")
    args = parser.parse_args()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.certificate, args.private_key)
    context.set_alpn_protocols(["h2"])
    with socket.create_server(("127.0.0.1", args.port)) as listener:
        while True:
            plain, _ = listener.accept()
            plain.settimeout(5)
            try:
                tls_socket = context.wrap_socket(plain, server_side=True)
            except (ssl.SSLError, OSError):
                # Readiness probes never finish TLS.
                plain.close()
                continue
            if tls_socket.selected_alpn_protocol() != "h2":
                tls_socket.close()
                continue
            tls_socket.settimeout(None)
            threading.Thread(target=serve, args=(tls_socket,), daemon=True).start()


if __name__ == "__main__":
    main()
