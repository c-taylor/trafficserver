#!/usr/bin/env python3
'''
HTTP/2 client, with its own HTTP/1.1 origin, that records which frames ATS
writes after a GOAWAY.

With an error trigger the client causes a connection error while ATS is
streaming a response body, then reads raw frames until ATS closes the
connection. Nothing may follow the GOAWAY that reports the error.

With no trigger ATS shuts the session down gracefully, because the remap
rule adds Connection: close to the response, and the response must still
finish after the GOAWAY.
'''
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

import argparse
import socket
import ssl
import sys
import threading
import time

import hpack

CONNECTION_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

FRAME_TYPE_DATA = 0x00
FRAME_TYPE_HEADERS = 0x01
FRAME_TYPE_SETTINGS = 0x04
FRAME_TYPE_PING = 0x06
FRAME_TYPE_GOAWAY = 0x07
FRAME_TYPE_WINDOW_UPDATE = 0x08

FRAME_TYPE_NAMES = {
    0x00: 'DATA',
    0x01: 'HEADERS',
    0x02: 'PRIORITY',
    0x03: 'RST_STREAM',
    0x04: 'SETTINGS',
    0x05: 'PUSH_PROMISE',
    0x06: 'PING',
    0x07: 'GOAWAY',
    0x08: 'WINDOW_UPDATE',
    0x09: 'CONTINUATION',
}

FLAG_ACK = 0x01
FLAG_END_STREAM = 0x01
FLAG_END_HEADERS = 0x04

SETTINGS_INITIAL_WINDOW_SIZE = 0x4
MAX_WINDOW_SIZE = 2**31 - 1
DEFAULT_WINDOW_SIZE = 65535
STREAM_ID = 1

# The error triggers. Two are FLOW_CONTROL_ERROR connection errors: a
# SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1, and a connection WINDOW_UPDATE
# that takes the connection window above 2^31-1, which any increment of
# 2^31-1 does while the window is still open. The third is a FRAME_SIZE_ERROR
# that ATS detects on the frame header alone: a length of 2^24-1, above any
# SETTINGS_MAX_FRAME_SIZE ATS can advertise.
TRIGGER_SETTINGS = 'settings'
TRIGGER_WINDOW_UPDATE = 'window-update'
TRIGGER_FRAME_SIZE = 'frame-size'
# The frame size error again, sent once a graceful shutdown's second GOAWAY
# has half-closed the connection.
TRIGGER_FRAME_SIZE_AFTER_SHUTDOWN = 'frame-size-after-shutdown'
TRIGGER_NONE = 'none'
NO_ERROR = 0x0
FLOW_CONTROL_ERROR = 0x3
FRAME_SIZE_ERROR = 0x6
MAX_FRAME_LENGTH = 2**24 - 1
TRIGGER_ERROR_CODES = {
    TRIGGER_SETTINGS: FLOW_CONTROL_ERROR,
    TRIGGER_WINDOW_UPDATE: FLOW_CONTROL_ERROR,
    TRIGGER_FRAME_SIZE: FRAME_SIZE_ERROR,
    TRIGGER_FRAME_SIZE_AFTER_SHUTDOWN: FRAME_SIZE_ERROR,
}
# The triggers whose response ATS shuts down gracefully.
SHUTDOWN_TRIGGERS = (TRIGGER_NONE, TRIGGER_FRAME_SIZE_AFTER_SHUTDOWN)
SHUTDOWN_GOAWAY_COUNT = 2

# The error cases flood a body far larger than the test reads, so ATS is
# still queuing DATA when the error arrives. The graceful case paces a body
# across both GOAWAYs of the shutdown, the second of which ATS sends about
# 2 seconds after the first.
FLOOD_BODY_LENGTH = 1 << 30
FLOOD_CHUNK = b'f' * 65536
PACED_CHUNK = b'p' * 16384
PACED_CHUNK_COUNT = 64
PACED_CHUNK_INTERVAL = 0.05


def make_frame(frame_type: int, flags: int = 0, stream_id: int = 0, payload: bytes = b'') -> bytes:
    '''Serialize an HTTP/2 frame.

    :param frame_type: The frame type.
    :param flags: The frame flags.
    :param stream_id: The stream the frame belongs to.
    :param payload: The frame payload.
    :return: The serialized frame.
    '''
    return len(payload).to_bytes(3, 'big') + bytes([frame_type, flags]) + (stream_id & 0x7FFFFFFF).to_bytes(4, 'big') + payload


def make_settings(identifier: int, value: int) -> bytes:
    '''Serialize a SETTINGS frame with one parameter.

    :param identifier: The setting identifier.
    :param value: The setting value, which may be out of range on purpose.
    :return: The serialized frame.
    '''
    return make_frame(FRAME_TYPE_SETTINGS, payload=identifier.to_bytes(2, 'big') + value.to_bytes(4, 'big'))


def make_window_update(stream_id: int, increment: int) -> bytes:
    '''Serialize a WINDOW_UPDATE frame.

    :param stream_id: The stream to update, 0 for the connection.
    :param increment: The window size increment, in bytes.
    :return: The serialized frame.
    '''
    return make_frame(FRAME_TYPE_WINDOW_UPDATE, stream_id=stream_id, payload=increment.to_bytes(4, 'big'))


def read_exact(sock: ssl.SSLSocket, size: int) -> bytes:
    '''Read exactly @a size bytes from @a sock.

    :param sock: The socket to read from.
    :param size: The number of bytes to read.
    :return: The bytes read.
    '''
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(min(remaining, 1 << 20))
        if not chunk:
            raise EOFError('socket closed')
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def read_frame(sock: ssl.SSLSocket) -> tuple[int, int, int, bytes]:
    '''Read a single HTTP/2 frame from @a sock.

    :param sock: The socket to read from.
    :return: The frame type, flags, stream id, and payload.
    '''
    header = read_exact(sock, 9)
    length = int.from_bytes(header[0:3], 'big')
    frame_type = header[3]
    flags = header[4]
    stream_id = int.from_bytes(header[5:9], 'big') & 0x7FFFFFFF
    payload = read_exact(sock, length)
    return frame_type, flags, stream_id, payload


def describe(frame_type: int, flags: int, stream_id: int, payload: bytes) -> str:
    '''Describe a frame for the log.

    :param frame_type: The frame type.
    :param flags: The frame flags.
    :param stream_id: The stream the frame belongs to.
    :param payload: The frame payload.
    :return: A one-line description.
    '''
    name = FRAME_TYPE_NAMES.get(frame_type, f'type-{frame_type}')
    return f'{name} stream={stream_id} flags=0x{flags:02x} length={len(payload)}'


class Origin:
    '''An HTTP/1.1 origin that answers one request with a flooded or a paced body.'''

    def __init__(self, port: int, is_paced: bool, timeout: float):
        '''Listen on @a port.

        :param port: The port to listen on.
        :param is_paced: Whether to pace a short body rather than flood a long one.
        :param timeout: How long, in seconds, to wait for the request and for each write.
        '''
        self.is_paced = is_paced
        self.timeout = timeout
        self.body_length = len(PACED_CHUNK) * PACED_CHUNK_COUNT if is_paced else FLOOD_BODY_LENGTH
        self.error: str | None = None
        self._listener = socket.create_server(('127.0.0.1', port))
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        '''Start serving one connection.'''
        self._thread.start()

    def join(self) -> None:
        '''Wait for the origin to finish.'''
        self._thread.join(self.timeout)
        self._listener.close()

    def _serve(self) -> None:
        '''Answer one request, then write the body until it ends or ATS closes the connection.'''
        try:
            self._listener.settimeout(self.timeout)
            conn, _ = self._listener.accept()
            with conn:
                conn.settimeout(self.timeout)
                request = b''
                while b'\r\n\r\n' not in request:
                    data = conn.recv(4096)
                    if not data:
                        raise EOFError('ATS closed the origin connection before sending a request')
                    request += data
                conn.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {self.body_length}\r\n\r\n'.encode())
                try:
                    if self.is_paced:
                        for _ in range(PACED_CHUNK_COUNT):
                            conn.sendall(PACED_CHUNK)
                            time.sleep(PACED_CHUNK_INTERVAL)
                    else:
                        for _ in range(FLOOD_BODY_LENGTH // len(FLOOD_CHUNK)):
                            conn.sendall(FLOOD_CHUNK)
                except (BrokenPipeError, ConnectionResetError):
                    # ATS closes the origin connection when it closes the client's.
                    pass
        except (OSError, EOFError) as e:
            self.error = f'{type(e).__name__}: {e}'


def complete_handshake(sock: ssl.SSLSocket) -> None:
    '''Exchange the connection preface and SETTINGS, opening every window as wide as HTTP/2 allows.

    :param sock: The socket to handshake on.
    '''
    sock.sendall(
        CONNECTION_PREFACE
        + make_settings(SETTINGS_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE)
        + make_window_update(0, MAX_WINDOW_SIZE - DEFAULT_WINDOW_SIZE)
    )

    has_acked_peer_settings = False
    has_received_settings_ack = False
    while not (has_acked_peer_settings and has_received_settings_ack):
        frame_type, flags, _, _ = read_frame(sock)
        if frame_type != FRAME_TYPE_SETTINGS:
            continue
        if flags & FLAG_ACK:
            has_received_settings_ack = True
        else:
            sock.sendall(make_frame(FRAME_TYPE_SETTINGS, FLAG_ACK))
            has_acked_peer_settings = True


def send_request(sock: ssl.SSLSocket) -> None:
    '''Send a GET on stream 1.

    :param sock: The socket to send on.
    '''
    block = hpack.Encoder().encode(
        [
            (':method', 'GET'),
            (':scheme', 'https'),
            (':authority', 'example.com'),
            (':path', '/goaway'),
        ]
    )
    sock.sendall(make_frame(FRAME_TYPE_HEADERS, FLAG_END_STREAM | FLAG_END_HEADERS, STREAM_ID, block))


def read_body_bytes(sock: ssl.SSLSocket, count: int) -> None:
    '''Read frames until at least @a count bytes of the response body have arrived.

    :param sock: The socket to read from.
    :param count: The number of body bytes to wait for.
    '''
    received = 0
    while received < count:
        frame_type, _, stream_id, payload = read_frame(sock)
        if frame_type == FRAME_TYPE_GOAWAY:
            raise AssertionError(f'GOAWAY before the error: {payload.hex()}')
        if frame_type == FRAME_TYPE_DATA and stream_id == STREAM_ID:
            received += len(payload)


def read_until_closed(sock: ssl.SSLSocket) -> tuple[list[bytes], list[str]]:
    '''Read frames until ATS closes the connection.

    :param sock: The socket to read from.
    :return: The payload of every GOAWAY, and a description of every frame after the first GOAWAY.
    '''
    goaways: list[bytes] = []
    after_goaway: list[str] = []
    try:
        while True:
            frame_type, flags, stream_id, payload = read_frame(sock)
            if goaways:
                after_goaway.append(describe(frame_type, flags, stream_id, payload))
            if frame_type == FRAME_TYPE_GOAWAY:
                goaways.append(payload)
    except (EOFError, ConnectionResetError, ssl.SSLError) as e:
        print(f'connection closed ({type(e).__name__})')
    return goaways, after_goaway


def print_goaway(payload: bytes) -> int:
    '''Print a GOAWAY frame and return its error code.

    :param payload: The GOAWAY frame payload.
    :return: The error code.
    '''
    last_stream_id = int.from_bytes(payload[0:4], 'big') & 0x7FFFFFFF
    error_code = int.from_bytes(payload[4:8], 'big')
    print(f'GOAWAY error_code={error_code} last_stream_id={last_stream_id}')
    return error_code


def send_trigger(sock: ssl.SSLSocket, trigger: str) -> None:
    '''Send the frame that causes the connection error.

    :param sock: The socket to send on.
    :param trigger: Which connection error to cause.
    '''
    if trigger == TRIGGER_SETTINGS:
        sock.sendall(make_settings(SETTINGS_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE + 1))
    elif trigger == TRIGGER_WINDOW_UPDATE:
        sock.sendall(make_window_update(0, MAX_WINDOW_SIZE))
    else:
        sock.sendall(MAX_FRAME_LENGTH.to_bytes(3, 'big') + bytes([FRAME_TYPE_PING, 0]) + (0).to_bytes(4, 'big'))


def run_error(sock: ssl.SSLSocket, trigger: str, streaming_bytes: int) -> int:
    '''Cause a connection error mid-body and require nothing after the GOAWAY.

    :param sock: The socket, with the request sent.
    :param trigger: Which connection error to cause.
    :param streaming_bytes: How many body bytes to read first, so that ATS is busy sending.
    :return: The process exit code.
    '''
    read_body_bytes(sock, streaming_bytes)
    send_trigger(sock, trigger)
    print(f'sent {trigger} trigger after {streaming_bytes} body bytes')
    return check_error_goaway(sock, trigger)


def run_error_after_shutdown(sock: ssl.SSLSocket) -> int:
    '''Cause a frame size error after both GOAWAYs of a graceful shutdown, and require its own GOAWAY.

    :param sock: The socket, with the request sent.
    :return: The process exit code.
    '''
    shutdown_goaways = 0
    while shutdown_goaways < SHUTDOWN_GOAWAY_COUNT:
        frame_type, flags, stream_id, payload = read_frame(sock)
        if frame_type == FRAME_TYPE_GOAWAY:
            error_code = print_goaway(payload)
            if error_code != NO_ERROR:
                print(f'FAIL: shutdown GOAWAY error code {error_code}, expected NO_ERROR', file=sys.stderr)
                return 1
            shutdown_goaways += 1
        elif frame_type == FRAME_TYPE_DATA and stream_id == STREAM_ID and flags & FLAG_END_STREAM:
            print(f'FAIL: the response ended after {shutdown_goaways} shutdown GOAWAYs', file=sys.stderr)
            return 1
    send_trigger(sock, TRIGGER_FRAME_SIZE)
    print(f'sent {TRIGGER_FRAME_SIZE} trigger after {shutdown_goaways} shutdown GOAWAYs')
    return check_error_goaway(sock, TRIGGER_FRAME_SIZE_AFTER_SHUTDOWN)


def check_error_goaway(sock: ssl.SSLSocket, trigger: str) -> int:
    '''Read until ATS closes the connection, and require a GOAWAY for the error with nothing after it.

    :param sock: The socket, with the trigger sent.
    :param trigger: The connection error caused.
    :return: The process exit code.
    '''
    goaways, after_goaway = read_until_closed(sock)
    if not goaways:
        print('FAIL: no GOAWAY before the connection closed', file=sys.stderr)
        return 1
    error_code = print_goaway(goaways[0])
    for line in after_goaway:
        print(f'after GOAWAY: {line}')
    print(f'frames after GOAWAY: {len(after_goaway)}')
    if error_code != TRIGGER_ERROR_CODES[trigger]:
        print(f'FAIL: GOAWAY error code {error_code}, expected {TRIGGER_ERROR_CODES[trigger]}', file=sys.stderr)
        return 1
    if after_goaway:
        print(f'FAIL: {len(after_goaway)} frames followed the GOAWAY', file=sys.stderr)
        return 1
    return 0


def run_graceful(sock: ssl.SSLSocket, body_length: int) -> int:
    '''Require the response to finish after a graceful shutdown GOAWAY.

    :param sock: The socket, with the request sent.
    :param body_length: The length of the response body, in bytes.
    :return: The process exit code.
    '''
    goaway_error_codes: list[int] = []
    body = 0
    body_after_goaway = 0
    has_ended = False
    while not has_ended:
        frame_type, flags, stream_id, payload = read_frame(sock)
        if frame_type == FRAME_TYPE_GOAWAY:
            goaway_error_codes.append(print_goaway(payload))
        elif frame_type == FRAME_TYPE_DATA and stream_id == STREAM_ID:
            body += len(payload)
            if goaway_error_codes:
                body_after_goaway += len(payload)
            has_ended = bool(flags & FLAG_END_STREAM)
    print(f'body={body} body_after_goaway={body_after_goaway} goaways={len(goaway_error_codes)}')
    if not goaway_error_codes:
        print('FAIL: the response ended before any GOAWAY', file=sys.stderr)
        return 1
    if any(code != NO_ERROR for code in goaway_error_codes):
        print(f'FAIL: GOAWAY error codes {goaway_error_codes}, expected NO_ERROR', file=sys.stderr)
        return 1
    if body_after_goaway == 0 or body != body_length:
        print(f'FAIL: expected the {body_length} byte body to continue after the GOAWAY', file=sys.stderr)
        return 1
    print('response completed after GOAWAY')
    return 0


def run(args: argparse.Namespace) -> int:
    '''Request a body through ATS and check the frames around the GOAWAY.

    :param args: The parsed command line arguments.
    :return: The process exit code.
    '''
    is_shutdown = args.trigger in SHUTDOWN_TRIGGERS
    origin = Origin(args.origin_port, is_shutdown, args.socket_timeout)
    origin.start()

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(['h2'])
    raw = socket.create_connection(('127.0.0.1', args.ats_port), timeout=args.socket_timeout)
    try:
        with ctx.wrap_socket(raw, server_hostname='localhost') as sock:
            if sock.selected_alpn_protocol() != 'h2':
                print(f'FAIL: failed to negotiate h2, got {sock.selected_alpn_protocol()!r}', file=sys.stderr)
                return 1
            complete_handshake(sock)
            send_request(sock)
            if args.trigger == TRIGGER_NONE:
                return run_graceful(sock, origin.body_length)
            if args.trigger == TRIGGER_FRAME_SIZE_AFTER_SHUTDOWN:
                return run_error_after_shutdown(sock)
            return run_error(sock, args.trigger, args.streaming_bytes)
    except TimeoutError:
        print(f'FAIL: no progress from ATS within {args.socket_timeout}s; origin error: {origin.error}', file=sys.stderr)
        return 1
    except (EOFError, ConnectionResetError, ssl.SSLError) as e:
        print(f'FAIL: the connection ended early: {type(e).__name__}: {e}; origin error: {origin.error}', file=sys.stderr)
        return 1
    finally:
        raw.close()
        origin.join()


def parse_args() -> argparse.Namespace:
    '''Parse the command line arguments.

    :return: The parsed arguments.
    '''
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ats_port', type=int, help='ATS TLS port')
    parser.add_argument('origin_port', type=int, help='port for the origin to listen on')
    parser.add_argument(
        '--trigger',
        choices=(TRIGGER_SETTINGS, TRIGGER_WINDOW_UPDATE, TRIGGER_FRAME_SIZE, TRIGGER_FRAME_SIZE_AFTER_SHUTDOWN, TRIGGER_NONE),
        required=True,
        help='the connection error to cause mid-body, or none for a graceful shutdown',
    )
    parser.add_argument(
        '--streaming-bytes',
        type=int,
        default=4 << 20,
        help='body bytes to read before causing the error, so that ATS is busy sending',
    )
    parser.add_argument('--socket-timeout', type=float, default=10.0, help='socket timeout in seconds')
    return parser.parse_args()


def main() -> int:
    return run(parse_args())


if __name__ == '__main__':
    raise SystemExit(main())
