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
"""HTTP/2 write intent with MSG_MORE: hand-offs with more to come cork the tail; running dry, flow control and resets push it.

Debug lines are the oracle: net_write_more logs "intent event=<flush event> more=<0|1>" for each change of a session's write
intent, and the net VC logs how it pushes a held tail when the intent turns to push. Debug builds also log "unsent tail" for a
tail that no ACK will send.
"""

import re
import sys
import time
from pathlib import Path
import pytest
from tools.uranium.services import (
    ATS,
    ATSFactory,
    CommandResult,
    ServiceFactory,
    debug_lines,
    debug_records,
    record_range,
    wait_for_debug_lines,
)

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="MSG_MORE is Linux-only")

TRANSPORTS = ("tls", "h2c")
# Set here so the write size threshold is known: the session hands off whatever is pending at the threshold.
WRITE_BLOCK = 262144
WRITE_FRACTION = 0.5
SIZE_THRESHOLD = int(WRITE_BLOCK * WRITE_FRACTION)
WATER_MARK = "proxy.config.http2.default_buffer_water_mark"
LOW_WATER_MARK = 1024  # The range minimum: every DATA frame after the first finds the write buffer at high water.
WRITE_TIME_THRESHOLD = "proxy.config.http2.write_time_threshold"
HOLD_MS = 40  # A dry stream's hold, set here so STALL_MS stays under the probe timer.
FIRST = 2 * SIZE_THRESHOLD + 1000  # Several hand-offs, then the stream runs dry.
REST = 1000  # One DATA frame, with END_STREAM.
LEAD_S = 0.3
HOLD_S = 2.0
LEAD_MS = int(LEAD_S * 1000)
STALL_MS = HOLD_MS + 150  # Under TCP's 200 ms probe timer, so a tail left for it fails; the debug lines prove the mechanism.
WINDOW = 16 * 1024 * 1024  # Wide open, so flow control never pushes.
DRIP_CLIENT = Path(__file__).with_name("drip_client.py")
FLUSH_TIMER_CLIENT = Path(__file__).with_name("flush_timer_client.py")
INTENT = re.compile(r"intent event=(\w+) more=([01]) session=(\d+)")
TAIL_PUSH = "push corked tail with TCP_CORK"
QUEUED_PUSH = "push left to queued pass"
PUSH_FAILED = "push corked tail failed"
# Debug builds log this for a sub-MSS remainder that TCP still holds, with none in flight, 50 ms after a pass or push without
# write intent: a tail no ACK will send.
UNSENT_TAIL = "unsent tail"


def msg_more_records(transport: str, msg_more: int) -> dict[str, object]:
    return {
        "proxy.config.ssl.server.write_msg_more": msg_more if transport == "tls" else 0,
        "proxy.config.net.write_msg_more": msg_more if transport == "h2c" else 0,
    }


def start_drip(
    ats_factory: ATSFactory,
    services: ServiceFactory,
    records: dict[str, object],
    first: int = FIRST,
    water_mark: int | None = LOW_WATER_MARK,
) -> ATS:
    """Start the drip origin and ATS, serving it over TLS and plaintext HTTP/2 with net_write_more debug lines.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param records: Extra records.
    :param first: Bytes in the origin's first part.
    :param water_mark: proxy.config.http2.default_buffer_water_mark, or None for the default.
    """
    port = services.allocate_port()
    origin = services.process(
        "origin",
        [
            sys.executable,
            Path(__file__).with_name("drip_origin.py"),
            str(port),
            "--first",
            str(first),
            "--rest",
            str(REST),
            "--lead",
            str(LEAD_S),
            "--hold",
            str(HOLD_S),
        ],
        ready_port=port,
    )
    ats = ats_factory.create("ts", enable_tls=True, enable_cache=False)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2 {ats.https_port}:ssl",
            "proxy.config.http2.write_buffer_block_size": WRITE_BLOCK,
            "proxy.config.http2.write_size_threshold": WRITE_FRACTION,
            WRITE_TIME_THRESHOLD: HOLD_MS,
            **debug_records("net_write_more"),
            **records,
        }
    )
    if water_mark is not None:
        ats.records.update({WATER_MARK: water_mark})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{port}/")
    origin.start()
    ats.start()
    if water_mark is not None:
        # Out of range, ATS would keep the default.
        low, high = record_range(ats, WATER_MARK)
        assert low <= water_mark <= high
    return ats


def client_command(ats: ATS, client: Path, transport: str, *options: str) -> list[object]:
    port = ats.https_port if transport == "tls" else ats.http_port
    return [sys.executable, client, str(port), *options, *(("--tls",) if transport == "tls" else ())]


def report_of(result: CommandResult) -> dict[str, int]:
    assert result.returncode == 0, result.output
    return {key: int(value) for key, value in re.findall(r"^(\w+)=(\d+)$", result.stdout, re.MULTILINE)}


def intents(ats: ATS) -> list[tuple[str, int]]:
    """Each change of write intent, in order, as (flush event, more); the tests run one session at a time."""
    changes = [INTENT.search(line) for line in debug_lines(ats, INTENT.pattern)]
    assert len({change.group(3) for change in changes}) <= 1, "intent changes from several sessions"
    result = [(change.group(1), int(change.group(2))) for change in changes]
    # One line per change: the session passes an intent on only when it differs.
    assert all(a[1] != b[1] for a, b in zip(result, result[1:])), result
    return result


def metric(ats: ATS, name: str) -> int:
    result = ats.traffic_ctl("metric", "get", name)
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


def wait_for_metric_above(ats: ATS, name: str, floor: int, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while metric(ats, name) <= floor:
        assert time.monotonic() < deadline, f"{name} stayed at {floor}"
        time.sleep(0.05)


def assert_no_failed_push(ats: ATS) -> None:
    assert not debug_lines(ats, PUSH_FAILED), debug_lines(ats, PUSH_FAILED)


def assert_no_unsent_tail(ats: ATS) -> None:
    """Debug builds log a tail TCP still holds; release builds log nothing, and there STALL_MS alone catches a held tail."""
    assert not debug_lines(ats, UNSENT_TAIL), debug_lines(ats, UNSENT_TAIL)


@pytest.mark.parametrize(
    "transport, priority, hold, msg_more",
    [
        *(pytest.param(t, p, h, 1, id=f"{t}-priority-{p}-hold-{h}") for t in TRANSPORTS for p in (0, 1) for h in (0, 1)),
        *(pytest.param(t, 0, 1, 0, id=f"{t}-write-msg-more-0") for t in TRANSPORTS),
    ],
)
def test_h2_cork_intent(
    ats_factory: ATSFactory, services: ServiceFactory, transport: str, priority: int, hold: int, msg_more: int
) -> None:
    """A response that hands off with more to come, then runs dry for HOLD_S: running dry pushes the corked tail.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param transport: tls for h2 over TLS with proxy.config.ssl.server.write_msg_more, h2c for plaintext with
        proxy.config.net.write_msg_more.
    :param priority: proxy.config.http2.stream_priority_enabled.
    :param hold: Hold a dry stream's frames for HOLD_MS, or write them at once with a write_time_threshold of 0.
    :param msg_more: The transport's write_msg_more record.
    """
    records = {
        WRITE_TIME_THRESHOLD: HOLD_MS if hold else 0,
        "proxy.config.http2.stream_priority_enabled": priority,
        **msg_more_records(transport, msg_more),
    }
    ats = start_drip(ats_factory, services, records)
    report = report_of(
        services.process("client", client_command(ats, DRIP_CLIENT, transport, "--first", str(FIRST), "--window", str(WINDOW))).run(
            timeout=30
        )
    )
    assert report["received"] == FIRST + REST, report
    assert report["first_part_after_headers_ms"] < LEAD_MS + STALL_MS, report

    changes = intents(ats)
    # High water hands off with more to come.
    assert ("HIGH_WATER", 1) in changes, changes
    # The intent turned to push before the rest, not at END_STREAM after HOLD_S: the rest is one frame, so it changes nothing.
    assert changes[-1][1] == 0 and changes[-1][0] != "FRAME_WRITTEN", changes
    pushes = debug_lines(ats, f"{TAIL_PUSH}|{QUEUED_PUSH}")
    if msg_more:
        assert pushes, "no corked tail was pushed"
    else:
        assert not pushes, pushes
    assert_no_failed_push(ats)
    assert_no_unsent_tail(ats)


@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("priority", (0, 1))
def test_h2_cork_intent_no_window(ats_factory: ATSFactory, services: ServiceFactory, transport: str, priority: int) -> None:
    """A client that returns credit only once a whole window arrives: each window exhaustion pushes the corked tail.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param transport: tls or h2c, with that transport's write_msg_more set.
    :param priority: proxy.config.http2.stream_priority_enabled.
    """
    window = 2 * SIZE_THRESHOLD
    exhaustions = 2
    first = exhaustions * window + 1000
    records = {"proxy.config.http2.stream_priority_enabled": priority, **msg_more_records(transport, 1)}
    ats = start_drip(ats_factory, services, records, first=first)
    report = report_of(
        services.process(
            "client", client_command(ats, DRIP_CLIENT, transport, "--first", str(first), "--window", str(window), "--hold-window")
        ).run(timeout=30)
    )
    assert report["received"] == first + REST, report
    assert report["window_updates"] == exhaustions, report
    # A held tail would wait for TCP's probe timer: the client needs those bytes before it returns credit.
    assert report["first_part_after_headers_ms"] < LEAD_MS + STALL_MS, report

    changes = intents(ats)
    assert changes.count(("NO_WINDOW", 0)) >= exhaustions, changes
    assert len(debug_lines(ats, f"{TAIL_PUSH}|{QUEUED_PUSH}")) >= exhaustions
    assert_no_failed_push(ats)
    assert_no_unsent_tail(ats)


@pytest.mark.parametrize("priority", (0, 1))
@pytest.mark.parametrize("transport", TRANSPORTS)
def test_h2_cork_intent_reset(ats_factory: ATSFactory, services: ServiceFactory, transport: str, priority: int) -> None:
    """A stream reset after its hand-off leaves no frame to push the tail; WRITE_DRAINED pushes it with TCP_CORK.

    With priority, WRITE_DRAINED defers to a queued priority pass, and a pass that finds no stream pushes a drained buffer.
    A stream that ran dry with frames pending just before its reset has armed the flush timer, which pushes first.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param transport: tls or h2c, with that transport's write_msg_more set.
    :param priority: proxy.config.http2.stream_priority_enabled.
    """
    bulk = 64 * 1024 * 1024
    small = 100
    records = {
        **msg_more_records(transport, 1),
        # The client answers each DATA frame that follows its reset with RST_STREAM.
        "proxy.config.http2.max_rst_stream_frames_per_minute": -1,
        "proxy.config.http2.stream_priority_enabled": priority,
    }
    ats = start_drip(ats_factory, services, records, water_mark=None)
    stall_file = ats.run_directory / "stall"
    go_file = ats.run_directory / "go"
    client = services.process(
        "client",
        client_command(
            ats,
            FLUSH_TIMER_CLIENT,
            transport,
            # Above the bulk body, so flow control never pushes.
            "--window",
            str(4 * bulk),
            "--path",
            f"/drip?first={bulk}&rest=0&lead=0&hold=0",
            "--path",
            f"/drip?first={small}&rest=0&lead=0&hold=0",
            "--reset-after-bytes",
            str(WRITE_BLOCK),
            "--stall-file",
            str(stall_file),
            "--wait-file",
            str(go_file),
        ),
    )
    nodata = metric(ats, "proxy.process.net.calls_to_write_nodata")
    client.start()
    client.wait_for_output("STALLED", timeout=30)
    # ATS has filled the socket, so its last hand-off, with more to come, stays queued.
    wait_for_metric_above(ats, "proxy.process.net.calls_to_write_nodata", nodata)
    pushes = len(debug_lines(ats, TAIL_PUSH))
    before = intents(ats)
    assert before and before[-1][1] == 1, before
    stall_file.touch()
    client.wait_for_output("WAITING", timeout=30)
    # No frame follows the reset: WRITE_DRAINED, with priority PRIORITY_IDLE, or the stream's armed flush timer ends the intent.
    deadline = time.monotonic() + 10
    while not (after := intents(ats)[len(before) :]) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert after, "the intent stayed MORE after the reset"
    event, more = after[0]
    assert more == 0 and event in ("WRITE_DRAINED", "PRIORITY_IDLE", "FLUSH_TIMER"), after
    print(f"reset tail pushed by {event}")
    if event != "FLUSH_TIMER":
        # The drained buffer's tail has no queued pass to push it.
        wait_for_debug_lines(ats, TAIL_PUSH, pushes + 1)
    go_file.touch()
    report = report_of(client.wait(timeout=60))
    assert report["received_2"] == small, report
    assert report["end_after_request_ms_2"] < STALL_MS, report
    assert_no_failed_push(ats)


@pytest.mark.parametrize("transport", TRANSPORTS)
def test_h2_cork_intent_trickle_beside_bulk(ats_factory: ATSFactory, services: ServiceFactory, transport: str) -> None:
    """A trickle beside a bulk stream on one connection: each drip arrives promptly, not at the bulk's end.

    The bulk hands off with more to come; the trickle runs dry after each drip, so its frames wait for the flush timer or join
    the bulk's next hand-off.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param transport: tls or h2c, with that transport's write_msg_more set.
    """
    drip_bytes = 100
    drips = 10
    drip_interval_s = 0.2
    lead_s = 0.5
    bulk_chunk = 4 * SIZE_THRESHOLD  # Each chunk hands off with more to come.
    bulk_interval_s = 0.05
    # The bulk outlasts the trickle's last drip by a second.
    bulk_chunks = int((lead_s + drips * drip_interval_s + 1) / bulk_interval_s)
    ats = start_drip(ats_factory, services, msg_more_records(transport, 1), water_mark=None)
    trickle = (
        f"/drip?first={drip_bytes * drips}&rest=0&lead={lead_s}&hold=0&drip_bytes={drip_bytes}&drip_interval={drip_interval_s}"
    )
    bulk = f"/drip?first={bulk_chunk * bulk_chunks}&rest=0&lead=0&hold=0&drip_bytes={bulk_chunk}&drip_interval={bulk_interval_s}"
    result = services.process(
        "client",
        client_command(
            ats, DRIP_CLIENT, transport, "--window", str(WINDOW), "--path", trickle, "--bulk-path", bulk, "--chunk", str(drip_bytes)
        ),
    ).run(timeout=60)
    report = report_of(result)
    assert report["received"] == drip_bytes * drips, report
    assert report["bulk_received"] == bulk_chunk * bulk_chunks, report

    arrivals = [int(ms) for ms in re.search(r"chunks_after_headers_ms=([\d,]+)", result.stdout).group(1).split(",")]
    assert len(arrivals) == drips, result.output
    for i, arrival_ms in enumerate(arrivals):
        sent_ms = (lead_s + i * drip_interval_s) * 1000
        assert arrival_ms < sent_ms + STALL_MS, f"drip {i} arrived {arrival_ms} ms after the headers, sent at {sent_ms:.0f}"
    # The bulk was still flowing when the last drip arrived, so the drips did not just wait for its end.
    assert report["bulk_end_after_headers_ms"] > arrivals[-1], report
    assert any(more for _, more in intents(ats)), "the bulk never handed off with more to come"
    assert_no_failed_push(ats)
    assert_no_unsent_tail(ats)
