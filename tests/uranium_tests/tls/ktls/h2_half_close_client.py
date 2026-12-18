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
"""Fetch one object over HTTP/2 on TLS, send a FIN part way through the body and keep reading to EOF; report what arrived."""

import argparse
import hashlib
import json
import socket
import ssl

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived
from h2.settings import SettingCodes

MAX_WINDOW = 2**31 - 1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("path")
    parser.add_argument("--host", default="ktls.example")
    parser.add_argument("--fin-after", type=int, required=True, help="body bytes to receive before shutdown(SHUT_WR)")
    args = parser.parse_args()

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2"])
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=args.host)
    sock = socket.create_connection(("127.0.0.1", args.port), timeout=20)

    def flush() -> None:
        pending = outgoing.read()
        if pending:
            sock.sendall(pending)

    while True:
        try:
            tls.do_handshake()
            break
        except ssl.SSLWantReadError:
            flush()
            data = sock.recv(65536)
            assert data, "EOF during the handshake"
            incoming.write(data)
    flush()

    # Windows large enough that the client never needs to send again once it has sent its FIN.
    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: MAX_WINDOW})
    conn.increment_flow_control_window(MAX_WINDOW - 65535)
    conn.send_headers(
        1, [(":method", "GET"), (":scheme", "https"), (":authority", args.host), (":path", args.path)], end_stream=True
    )
    tls.write(conn.data_to_send())
    flush()

    plaintext = 0
    body = hashlib.sha256()
    body_len = 0
    fin_sent = False
    ended = "open"
    while True:
        data = sock.recv(65536)
        if not data:
            ended = "eof"
        incoming.write(data)
        while True:
            try:
                chunk = tls.read(65536)
            except ssl.SSLWantReadError:
                break
            except ssl.SSLZeroReturnError:
                ended = "close_notify"
                break
            if not chunk:
                ended = "close_notify"
                break
            plaintext += len(chunk)
            for event in conn.receive_data(chunk):
                if isinstance(event, DataReceived):
                    body.update(event.data)
                    body_len += len(event.data)
        if ended != "open":
            break
        wire = conn.data_to_send()
        if fin_sent:
            continue
        if wire:
            tls.write(wire)
            flush()
        if body_len >= args.fin_after:
            # A FIN without close_notify: ATS sees EOS and closes while the body is still flowing.
            sock.shutdown(socket.SHUT_WR)
            fin_sent = True

    print(
        json.dumps(
            {
                "plaintext": plaintext,
                "body_len": body_len,
                "sha256": body.hexdigest(),
                "fin_sent": fin_sent,
                "ended": ended,
                "partial_record_bytes": incoming.pending,
            }
        )
    )


if __name__ == "__main__":
    main()
