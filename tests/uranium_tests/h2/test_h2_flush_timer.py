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
"""HTTP/2 flush timer: DATA held when a stream runs dry is written after write_time_threshold, or at once at 0."""

import itertools
import re
import sys
import time
from pathlib import Path

import pytest
from tools.uranium.services import (
    ATS,
    ATSFactory,
    CommandResult,
    ProcessService,
    ServiceFactory,
    debug_lines,
    debug_records,
    record_default,
)

WRITE_TIME_THRESHOLD = "proxy.config.http2.write_time_threshold"
FIRST = 1000
REST = 19000
LEAD_S = 0.3
HOLD_S = 3.0
SHORT_HOLD_S = 2.0  # The rest still arrives after a LONG_MS hold ends.
LONG_MS = 1000  # A hold that timing tells apart from an immediate write.
SHORT_MS = 200  # A hold that timing tells apart from LONG_MS.
LEAD_MS = int(LEAD_S * 1000)
EARLY_MS = 100  # HEADERS transit shortens the measured gap.
LATE_MS = 500  # Half of LONG_MS: neither an immediate write nor a held one can pass for the other.
# The tests stay under the write size threshold; set here so a change of default cannot invalidate them.
WRITE_BLOCK = 262144
WRITE_FRACTION = 0.5
SIZE_THRESHOLD = int(WRITE_BLOCK * WRITE_FRACTION)
DEFAULT_WINDOW = 65535  # RFC 9113 default SETTINGS_INITIAL_WINDOW_SIZE.
DRIP_CLIENT = Path(__file__).with_name("drip_client.py")
FLUSH_TIMER_CLIENT = Path(__file__).with_name("flush_timer_client.py")
UPLOAD_CLIENT = Path(__file__).with_name("drip_upload_client.py")
UPLOAD_ORIGIN = Path(__file__).with_name("h2_upload_origin.py")
TEST_SSL = Path(__file__).parents[2] / "tools" / "ssl"
QUICK_PATH = "/drip?lead=0&hold=0"
PROBE_PATH = "/drip?lead=0&hold=0.05"  # Runs dry once with frames pending; END_STREAM then writes them.
ARMING = r"Arming flush timer for (\d+) ms"
EARLIER = r"Arming flush timer for \d+ ms, earlier than armed"
CANCELING = r"Canceling flush timer"
HOLDING = r"Ran dry with frames pending: hold up to (\d+) ms"
DATA_FRAME = r"Send a DATA frame"
UPLOAD_LEAD_S = 1.0  # Long enough for ATS to open its origin session and acknowledge the origin's SETTINGS.
UPLOAD_SENT = r"^first_sent_at=(\S+)$"
UPLOAD_REPORT = r"^settings_acked_at=(\S+) first_data_at=(\S+) received=(\d+)$"


def start_drip(
    ats_factory: ATSFactory,
    services: ServiceFactory,
    records: dict[str, object],
    *origin_options: str,
    overrides: dict[str, int] | None = None,
) -> ATS:
    """Start the drip origin and ATS, serving it over plaintext HTTP/2 with http2_con debug lines.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param records: Extra records.
    :param origin_options: drip_origin.py options, overriding the module defaults.
    :param overrides: write_time_threshold set with conf_remap on the remap rule of each path prefix, as /prefix/drip.
    """
    port = services.allocate_port()
    origin = services.process(
        "origin",
        [
            sys.executable,
            Path(__file__).with_name("drip_origin.py"),
            str(port),
            "--first",
            str(FIRST),
            "--rest",
            str(REST),
            "--lead",
            str(LEAD_S),
            "--hold",
            str(HOLD_S),
            *origin_options,
        ],
        ready_port=port,
    )
    ats = ats_factory.create("ts", enable_cache=False)
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2",
            "proxy.config.http2.write_buffer_block_size": WRITE_BLOCK,
            "proxy.config.http2.write_size_threshold": WRITE_FRACTION,
            **debug_records("http2_con"),
            **records,
        }
    )
    for prefix, threshold_ms in (overrides or {}).items():
        assert ats.plugin_exists("conf_remap.so"), "conf_remap.so is required"
        ats.remap_config.add_line(
            f"map http://drip.example/{prefix}/ http://127.0.0.1:{port}/ "
            f"@plugin=conf_remap.so @pparam={WRITE_TIME_THRESHOLD}={threshold_ms}"
        )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{port}/")
    origin.start()
    ats.start()
    return ats


def report_of(result: CommandResult) -> dict[str, int]:
    """Parse a client's key=value report lines, checking that it exited cleanly.

    :param result: The finished client process.
    """
    assert result.returncode == 0, result.output
    return {key: int(value) for key, value in re.findall(r"^(\w+)=(\d+)$", result.stdout, re.MULTILINE)}


def drip(services: ServiceFactory, ats: ATS, *options: str) -> dict[str, int]:
    """Fetch /drip with drip_client.py and return its report, checking that the whole body arrived.

    :param services: Client factory.
    :param ats: The running proxy.
    :param options: drip_client.py options.
    """
    report = report_of(services.process("client", [sys.executable, DRIP_CLIENT, str(ats.http_port), *options]).run(timeout=30))
    assert report["received"] == FIRST + REST, report
    return report


def values(ats: ATS, expression: str) -> list[int]:
    """The integer each matching debug line has logged so far.

    :param ats: Proxy started with http2_con debug lines.
    :param expression: Regular expression whose first group is the integer.
    """
    return [int(re.search(expression, line).group(1)) for line in debug_lines(ats, expression)]


def arms(ats: ATS) -> list[int]:
    """The delay, in milliseconds, of each flush timer armed so far.

    :param ats: Proxy started with http2_con debug lines.
    """
    return values(ats, ARMING)


def holds(ats: ATS) -> list[int]:
    """The write_time_threshold, in milliseconds, of each stream that has run dry with frames pending so far.

    :param ats: Proxy started with http2_con debug lines.
    """
    return values(ats, HOLDING)


def assert_held(gap_ms: int, held_ms: int) -> None:
    """The first DATA, gap_ms after the headers, left held_ms after the origin sent it at LEAD_MS.

    :param gap_ms: Milliseconds from the response headers to the first DATA.
    :param held_ms: The expected hold, in milliseconds.
    """
    assert LEAD_MS + held_ms - EARLY_MS <= gap_ms <= LEAD_MS + held_ms + LATE_MS, (
        f"first DATA arrived {gap_ms} ms after the headers, expected ~{LEAD_MS + held_ms}"
    )


def assert_unheld(gap_ms: int) -> None:
    """The first DATA, gap_ms after the headers, was written without waiting for a LONG_MS timer.

    :param gap_ms: Milliseconds from the response headers to the first DATA.
    """
    assert gap_ms < LEAD_MS + LATE_MS, f"first DATA arrived {gap_ms} ms after the headers"


def assert_serving(ats: ATS, services: ServiceFactory) -> None:
    """ATS is alive and logged no assertion, and a fresh connection gets a whole response.

    :param ats: The running proxy.
    :param services: Client factory.
    """
    assert ats.is_running, ats.process_output
    report = report_of(
        services.process("fresh-client", [sys.executable, FLUSH_TIMER_CLIENT, str(ats.http_port), "--path", QUICK_PATH]).run(
            timeout=30
        )
    )
    assert report["received_1"] == FIRST + REST, report
    for log in (ats.traffic_out, ats.diags_log):
        text = log.read_text(errors="replace") if log.exists() else ""
        assert re.search(r"FATAL|Fatal:|failed assertion", text) is None, text


def wait_for_threshold(ats: ATS, services: ServiceFactory, threshold_ms: int, timeout: float = 10) -> None:
    """Fetch PROBE_PATH on fresh connections until a stream holds for threshold_ms: the new value has reached HttpConfig.

    :param ats: Proxy started with http2_con debug lines.
    :param services: Client factory.
    :param threshold_ms: The write_time_threshold to wait for, in milliseconds.
    :param timeout: Seconds to wait.
    """
    deadline = time.monotonic() + timeout
    for attempt in itertools.count():
        seen = len(holds(ats))
        report = report_of(
            services.process(
                f"probe-{attempt}", [sys.executable, FLUSH_TIMER_CLIENT, str(ats.http_port), "--path", PROBE_PATH]
            ).run(timeout=30)
        )
        assert report["received_1"] == FIRST + REST, report
        if threshold_ms in holds(ats)[seen:]:
            return
        assert time.monotonic() < deadline, f"no stream held for {threshold_ms} ms: {holds(ats)}"
        time.sleep(0.2)


@pytest.mark.parametrize(
    "threshold_ms",
    (
        pytest.param(None, id="default"),
        pytest.param(LONG_MS, id="long"),
        pytest.param(0, id="zero"),
    ),
)
def test_h2_flush_timer(ats_factory: ATSFactory, services: ServiceFactory, threshold_ms: int | None) -> None:
    """The origin sends 1000 bytes, then pauses: they are held for write_time_threshold, or written at once at 0.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param threshold_ms: proxy.config.http2.write_time_threshold, or None for the default.
    """
    ats = start_drip(ats_factory, services, {} if threshold_ms is None else {WRITE_TIME_THRESHOLD: threshold_ms})
    threshold_ms = int(record_default(ats, WRITE_TIME_THRESHOLD)) if threshold_ms is None else threshold_ms
    gap_ms = drip(services, ats)["first_data_after_headers_ms"]
    assert holds(ats) and set(holds(ats)) == {threshold_ms}, holds(ats)
    if threshold_ms:
        assert arms(ats) and set(arms(ats)) == {threshold_ms}, arms(ats)
        assert_held(gap_ms, threshold_ms)
    else:
        assert not arms(ats), arms(ats)
        assert_unheld(gap_ms)


def test_h2_flush_timer_first_deadline(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """The timer is never re-armed later: a stream that keeps running dry and refilling is written at the first deadline.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    drip_bytes = 100
    drip_interval_s = 0.005
    drip_s = 3
    first = drip_bytes * int(drip_s / drip_interval_s)
    # Neither a size-threshold flush nor window exhaustion writes the drip early.
    assert first < min(SIZE_THRESHOLD, DEFAULT_WINDOW)
    rest = 1000
    ats = start_drip(
        ats_factory,
        services,
        {WRITE_TIME_THRESHOLD: SHORT_MS},
        "--first",
        str(first),
        "--rest",
        str(rest),
        "--hold",
        "0.1",
        "--drip-bytes",
        str(drip_bytes),
        "--drip-interval",
        str(drip_interval_s),
    )
    result = services.process("client", [sys.executable, DRIP_CLIENT, str(ats.http_port)]).run(timeout=30)
    assert result.returncode == 0, result.output
    assert f"received={first + rest}" in result.stdout, result.output
    assert set(arms(ats)) == {SHORT_MS}, arms(ats)
    assert not debug_lines(ats, EARLIER), debug_lines(ats, EARLIER)
    # A timer re-armed at each dry point would hold the first DATA until the drip ends, drip_s later.
    assert_held(int(re.search(r"first_data_after_headers_ms=(\d+)", result.stdout).group(1)), SHORT_MS)


@pytest.mark.parametrize(
    "global_ms, override_ms",
    (
        pytest.param(LONG_MS, 0, id="override-0"),
        pytest.param(0, LONG_MS, id="override-long"),
    ),
)
def test_h2_flush_timer_remap(ats_factory: ATSFactory, services: ServiceFactory, global_ms: int, override_ms: int) -> None:
    """conf_remap sets write_time_threshold per remap rule: of two streams on one connection, only the one at LONG_MS is held.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param global_ms: proxy.config.http2.write_time_threshold in records.yaml, for /drip.
    :param override_ms: The value conf_remap sets for /override/drip.
    """
    ats = start_drip(
        ats_factory, services, {WRITE_TIME_THRESHOLD: global_ms}, "--hold", str(SHORT_HOLD_S), overrides={"override": override_ms}
    )
    report = report_of(
        services.process(
            "client", [sys.executable, FLUSH_TIMER_CLIENT, str(ats.http_port), "--path", "/drip", "--path", "/override/drip"]
        ).run(timeout=30)
    )
    assert report["received_1"] == report["received_2"] == FIRST + REST, report
    assert set(holds(ats)) == {global_ms, override_ms}, holds(ats)
    assert arms(ats) and set(arms(ats)) == {LONG_MS}, arms(ats)
    for index, threshold_ms in ((1, global_ms), (2, override_ms)):
        gap_ms = report[f"first_data_after_headers_ms_{index}"]
        if threshold_ms:
            assert_held(gap_ms, threshold_ms)
        else:
            assert_unheld(gap_ms)


@pytest.mark.parametrize("is_second_sooner", (True, False), ids=("earlier", "never-later"))
def test_h2_flush_timer_earliest_deadline(ats_factory: ATSFactory, services: ServiceFactory, is_second_sooner: bool) -> None:
    """Two streams with different values run dry in turn: the session writes both at the earlier of their deadlines.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param is_second_sooner: Whether the second stream to run dry has the shorter value, so the timer is re-armed earlier; otherwise
        the first deadline holds.
    """
    long_ms = 2000  # Far past either expected write, so neither stream's own long deadline can pass for it.
    first_lead_ms, second_lead_ms = LEAD_MS, LEAD_MS + 100  # The second runs dry before a SHORT_MS deadline of the first.
    ats = start_drip(ats_factory, services, {}, overrides={"long": long_ms, "short": SHORT_MS})
    first, second = ("long", "short") if is_second_sooner else ("short", "long")
    report = report_of(
        services.process(
            "client",
            [
                sys.executable,
                FLUSH_TIMER_CLIENT,
                str(ats.http_port),
                "--together",
                "--path",
                f"/{first}/drip?lead={first_lead_ms / 1000}",
                "--path",
                f"/{second}/drip?lead={second_lead_ms / 1000}",
            ],
        ).run(timeout=30)
    )
    assert report["received_1"] == report["received_2"] == FIRST + REST, report
    deadline_ms = (second_lead_ms if is_second_sooner else first_lead_ms) + SHORT_MS
    for index in (1, 2):
        first_data_ms = report[f"first_data_ms_{index}"]
        assert deadline_ms - EARLY_MS <= first_data_ms <= deadline_ms + LATE_MS, (index, deadline_ms, report)
    first_ms, second_ms = (long_ms, SHORT_MS) if is_second_sooner else (SHORT_MS, long_ms)
    assert holds(ats)[0] == first_ms and second_ms in holds(ats), holds(ats)
    if is_second_sooner:
        assert debug_lines(ats, EARLIER), "the shorter value did not re-arm the timer"


@pytest.mark.parametrize("threshold_ms", (0, SHORT_MS), ids=("zero", "short"))
def test_h2_flush_timer_live(ats_factory: ATSFactory, services: ServiceFactory, threshold_ms: int) -> None:
    """traffic_ctl config set reaches an existing session: its next stream holds for the new value.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param threshold_ms: proxy.config.http2.write_time_threshold after the change.
    """
    ats = start_drip(ats_factory, services, {WRITE_TIME_THRESHOLD: LONG_MS}, "--hold", str(SHORT_HOLD_S))
    go_file = ats.run_directory / "go"
    client = services.process(
        "client",
        [sys.executable, FLUSH_TIMER_CLIENT, str(ats.http_port), "--path", "/drip", "--path", "/drip", "--wait-file", str(go_file)],
    )
    client.start()
    client.wait_for_output("WAITING", timeout=30)
    result = ats.traffic_ctl("config", "set", WRITE_TIME_THRESHOLD, str(threshold_ms))
    assert result.returncode == 0, result.output
    wait_for_threshold(ats, services, threshold_ms)
    armed_before = len(arms(ats))
    go_file.touch()
    report = report_of(client.wait(timeout=30))
    assert report["received_1"] == report["received_2"] == FIRST + REST, report
    assert_held(report["first_data_after_headers_ms_1"], LONG_MS)
    armed_after = arms(ats)[armed_before:]
    if threshold_ms:
        assert armed_after and set(armed_after) == {threshold_ms}, armed_after
        assert_held(report["first_data_after_headers_ms_2"], threshold_ms)
    else:
        assert not armed_after, armed_after
        assert_unheld(report["first_data_after_headers_ms_2"])


@pytest.mark.parametrize("teardown", ("reset", "goaway"))
def test_h2_flush_timer_teardown(ats_factory: ATSFactory, services: ServiceFactory, teardown: str) -> None:
    """Reset the stream, or send GOAWAY and close, while the flush timer holds its DATA; ATS keeps serving.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param teardown: reset for RST_STREAM, read until after the timer fires; goaway for GOAWAY then close.
    """
    teardown_after_s = 0.5
    margin_s = 0.5
    deadline_s = LEAD_S + LONG_MS / 1000
    ats = start_drip(ats_factory, services, {WRITE_TIME_THRESHOLD: LONG_MS}, "--hold", str(SHORT_HOLD_S))
    options = [f"--{teardown}-after", str(teardown_after_s)]
    if teardown == "reset":
        options += ["--linger", str(deadline_s + margin_s)]
    report = report_of(
        services.process("client", [sys.executable, FLUSH_TIMER_CLIENT, str(ats.http_port), *options]).run(timeout=30)
    )
    # The bytes from LEAD_S were still held, until deadline_s.
    assert report[f"data_before_{teardown}_1"] == 0, report
    assert arms(ats) and set(arms(ats)) == {LONG_MS}, arms(ats)
    if teardown == "goaway":
        # Past the deadline of the timer the closed session had armed.
        time.sleep(deadline_s - teardown_after_s + margin_s)
    assert_serving(ats, services)


def test_h2_flush_timer_ping(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A PING answered during a hold writes the held DATA with its ACK, long before the timer.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drip(ats_factory, services, {WRITE_TIME_THRESHOLD: LONG_MS}, "--hold", str(SHORT_HOLD_S))
    report = report_of(
        services.process("client", [sys.executable, FLUSH_TIMER_CLIENT, str(ats.http_port), "--ping-after", "0.6"]).run(timeout=30)
    )
    assert report["received_1"] == FIRST + REST, report
    # The PING ACK's flush canceled the armed timer.
    assert debug_lines(ats, CANCELING), "no flush timer was canceled"
    ping_ms = report["ping_sent_after_headers_ms_1"]
    # The timer would write the bytes at LEAD_MS + LONG_MS; unheld, they arrive at LEAD_MS, before the PING.
    assert report["ping_ack_after_headers_ms_1"] < ping_ms + 250, report
    assert ping_ms <= report["first_data_after_headers_ms_1"] < ping_ms + 250, report


def test_h2_flush_timer_multi_stream(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A stream that ends writes the frames held for another stream, long before that stream's timer.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drip(ats_factory, services, {WRITE_TIME_THRESHOLD: LONG_MS})
    report = report_of(
        services.process(
            "client",
            [
                sys.executable,
                FLUSH_TIMER_CLIENT,
                str(ats.http_port),
                "--together",
                "--path",
                f"/drip?lead={LEAD_S}&hold={HOLD_S}",
                "--path",
                f"/drip?lead={2 * LEAD_S}&hold=0&rest=0",
            ],
        ).run(timeout=30)
    )
    assert report["received_1"] == FIRST + REST and report["received_2"] == FIRST, report
    # The second stream's END_STREAM flush canceled the timer the first one armed.
    assert arms(ats) and debug_lines(ats, CANCELING), "no flush timer was armed and canceled"
    # Held to its own deadline, the first stream's DATA would arrive ~LONG_MS - LEAD_MS after the second stream ends.
    assert report["first_data_ms_1"] <= report["end_ms_2"] + EARLY_MS, report


def test_h2_flush_timer_window_exhausted(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A stream that runs dry exactly as its flow-control window runs out is written at once, not held.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    # FIRST-byte WINDOW_UPDATEs average under proxy.config.http2.min_avg_window_update: ATS would reset the stream on the fifth.
    ats = start_drip(ats_factory, services, {WRITE_TIME_THRESHOLD: LONG_MS, "proxy.config.http2.min_avg_window_update": 0})
    # The first part uses the whole stream window.
    report = drip(services, ats, "--initial-window", str(FIRST))
    # Held, it would wait LONG_MS, and the peer's WINDOW_UPDATE with it.
    assert_unheld(report["first_data_after_headers_ms"])


def test_h2_flush_timer_priority(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """With stream priority, a delayed body larger than the default window still flows.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    first = 100000
    # Exhausts the connection window, under the write size threshold.
    assert DEFAULT_WINDOW < first < SIZE_THRESHOLD
    ats = start_drip(
        ats_factory, services, {"proxy.config.http2.stream_priority_enabled": 1}, "--first", str(first), "--rest", "1000"
    )
    result = services.process("client", [sys.executable, DRIP_CLIENT, str(ats.http_port), "--first", str(first)]).run(timeout=30)
    assert result.returncode == 0, result.output
    assert f"received={first + 1000}" in result.stdout, result.output
    # The whole first part, not just its first frames, arrives before the rest is sent at ~LEAD_S + HOLD_S.
    first_ms = int(re.search(r"first_part_after_headers_ms=(\d+)", result.stdout).group(1))
    assert first_ms < LEAD_S * 1000 + 1500, f"first part complete {first_ms} ms after the headers"


def test_h2_flush_timer_priority_trickle(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """With stream priority, a stream to a client that runs dry is written at once.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drip(ats_factory, services, {"proxy.config.http2.stream_priority_enabled": 1, WRITE_TIME_THRESHOLD: LONG_MS})
    report = drip(services, ats)
    # The priority path reached the dry stream.
    assert debug_lines(ats, r"No payload"), "the stream never ran dry"
    assert_unheld(report["first_data_after_headers_ms"])


def start_upload(
    ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, object], overrides: dict[str, int]
) -> tuple[ATS, ProcessService]:
    """Start the HTTP/2 upload origin and ATS, proxying plaintext HTTP/1.1 to it over TLS with http2_con debug lines.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param records: Extra records.
    :param overrides: write_time_threshold set with conf_remap on the remap rule of each path prefix, as /prefix/upload.
    """
    port = services.allocate_port()
    origin = services.process(
        "origin", [sys.executable, UPLOAD_ORIGIN, str(port), TEST_SSL / "server.pem", TEST_SSL / "server.key"], ready_port=port
    )
    ats = ats_factory.create("ts", enable_tls=True, enable_cache=False)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.ssl.client.alpn_protocols": "h2,http/1.1",
            "proxy.config.ssl.client.verify.server.policy": "PERMISSIVE",
            "proxy.config.http2.write_buffer_block_size": WRITE_BLOCK,
            "proxy.config.http2.write_size_threshold": WRITE_FRACTION,
            **debug_records("http2_con"),
            **records,
        }
    )
    for prefix, threshold_ms in overrides.items():
        assert ats.plugin_exists("conf_remap.so"), "conf_remap.so is required"
        ats.remap_config.add_line(
            f"map http://drip.example/{prefix}/ https://127.0.0.1:{port}/ "
            f"@plugin=conf_remap.so @pparam={WRITE_TIME_THRESHOLD}={threshold_ms}"
        )
    ats.remap_config.add_line(f"map / https://127.0.0.1:{port}/")
    origin.start()
    ats.start()
    return ats, origin


@pytest.mark.parametrize(
    "global_ms, override_ms",
    (
        pytest.param(None, None, id="default"),
        pytest.param(LONG_MS, None, id="long"),
        pytest.param(0, None, id="zero"),
        pytest.param(LONG_MS, 0, id="override-0"),
        pytest.param(0, LONG_MS, id="override-long"),
    ),
)
def test_h2_flush_timer_origin(
    ats_factory: ATSFactory, services: ServiceFactory, global_ms: int | None, override_ms: int | None
) -> None:
    """A request body to an HTTP/2 origin: the stream carrying it holds DATA for its transaction's write_time_threshold.

    The client sends the headers, then after UPLOAD_LEAD_S the FIRST bytes, then pauses, so ATS's stream to the origin runs
    dry with them pending. The SETTINGS ACK, a flushed frame that would write them early, has gone out by then.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param global_ms: proxy.config.http2.write_time_threshold in records.yaml, or None for the default.
    :param override_ms: The value conf_remap sets for /override/upload, or None to request /upload.
    """
    overrides = {} if override_ms is None else {"override": override_ms}
    ats, origin = start_upload(ats_factory, services, {} if global_ms is None else {WRITE_TIME_THRESHOLD: global_ms}, overrides)
    held_ms = override_ms if override_ms is not None else global_ms
    if held_ms is None:
        held_ms = int(record_default(ats, WRITE_TIME_THRESHOLD))
    path = "/upload" if override_ms is None else "/override/upload"
    command = [sys.executable, UPLOAD_CLIENT, str(ats.http_port), "--path", path, "--first", str(FIRST), "--rest", str(REST)]
    result = services.process("client", [*command, "--lead", str(UPLOAD_LEAD_S), "--hold", str(SHORT_HOLD_S)]).run(timeout=30)
    assert "status=200" in result.stdout, result.output
    first_sent_at = float(re.search(UPLOAD_SENT, result.stdout, re.MULTILINE).group(1))
    settings_acked_at, first_data_at, received = re.search(
        UPLOAD_REPORT, origin.wait_for_output(UPLOAD_REPORT), re.MULTILINE
    ).groups()
    assert int(received) == FIRST + REST, origin.output
    assert float(settings_acked_at) < first_sent_at, f"ATS acknowledged the origin's SETTINGS after FIRST was sent: {origin.output}"
    gap_ms = (float(first_data_at) - first_sent_at) * 1000
    assert holds(ats) and set(holds(ats)) == {held_ms}, holds(ats)
    if held_ms:
        assert arms(ats) and set(arms(ats)) == {held_ms}, arms(ats)
        assert held_ms - EARLY_MS <= gap_ms <= held_ms + LATE_MS, (
            f"first DATA reached the origin {gap_ms:.0f} ms after FIRST was sent"
        )
    else:
        assert not arms(ats), arms(ats)
        assert gap_ms < LATE_MS, f"first DATA reached the origin {gap_ms:.0f} ms after FIRST was sent"


def cache_hits(ats: ATS) -> int:
    """proxy.process.http.cache_hit_fresh.

    :param ats: The running proxy.
    """
    result = ats.traffic_ctl("metric", "get", "proxy.process.http.cache_hit_fresh")
    assert result.returncode == 0, result.output
    return int(result.stdout.split()[-1])


def test_h2_flush_timer_no_dry_point(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A cached body over several flow-control windows is written without its stream running dry, and arms no timer.

    The whole body is readable at once, so each window ends at the peer's flow-control limit, which flushes, and the last
    frame ends the stream.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    bulk = 4 * DEFAULT_WINDOW
    frames = bulk // 16384  # At least this many DATA frames at the largest payload ATS sends.
    origin = services.origin("origin")
    origin.add_response(
        {"headers": "GET /bulk HTTP/1.1\r\nHost: drip.example\r\n\r\n", "body": ""},
        {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {bulk}\r\nCache-Control: max-age=300\r\n\r\n", "body": "x" * bulk},
    )
    ats = ats_factory.create("ts")
    ats.records.update(
        {
            "proxy.config.http.server_ports": f"{ats.http_port}:proto=http2",
            "proxy.config.http2.write_buffer_block_size": WRITE_BLOCK,
            "proxy.config.http2.write_size_threshold": WRITE_FRACTION,
            **debug_records("http2_con"),
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    # The first fetch fills the cache; the cache write commits after the response ends, so retry until one hits.
    for attempt in range(5):
        hits, held, armed, sent = cache_hits(ats), len(holds(ats)), len(arms(ats)), len(debug_lines(ats, DATA_FRAME))
        command = [sys.executable, FLUSH_TIMER_CLIENT, str(ats.http_port), "--path", "/bulk"]
        report = report_of(services.process(f"client-{attempt}", command).run(timeout=30))
        assert report["received_1"] == bulk, report
        deadline = time.monotonic() + 2
        while cache_hits(ats) == hits and time.monotonic() < deadline:
            time.sleep(0.05)
        if cache_hits(ats) > hits:
            break
        time.sleep(0.5)
    else:
        raise AssertionError("/bulk never hit the cache")
    assert len(debug_lines(ats, DATA_FRAME)) - sent >= frames, debug_lines(ats, DATA_FRAME)[sent:]
    assert holds(ats)[held:] == [], holds(ats)[held:]
    assert arms(ats)[armed:] == [], arms(ats)[armed:]
