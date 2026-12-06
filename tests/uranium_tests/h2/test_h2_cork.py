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
"""HTTP/2 cork: DATA held when a stream runs dry is written after cork.timeout, or at once when disabled."""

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
    record_default,
    record_range,
    wait_for_debug_lines,
    wait_for_file_lines,
)

CORK_ENABLED = "proxy.config.http2.cork.enabled"
CORK_TIMEOUT = "proxy.config.http2.cork.timeout"
WRITE_TIME_THRESHOLD = "proxy.config.http2.write_time_threshold"
DEPRECATED = f"{WRITE_TIME_THRESHOLD} is deprecated"
FIRST = 1000
REST = 19000
LEAD_S = 0.3
HOLD_S = 3.0
SHORT_HOLD_S = 2.0  # The rest still arrives after a LONG_MS hold ends.
LONG_MS = 1000  # A hold that timing tells apart from an immediate write.
LEAD_MS = int(LEAD_S * 1000)
EARLY_MS = 100  # HEADERS transit shortens the measured gap.
LATE_MS = 500  # Half of LONG_MS: Neither an immediate write nor a held one can pass for the other.
# The tests stay under the write size threshold; Set here so a change of default cannot invalidate them.
WRITE_BLOCK = 262144
WRITE_FRACTION = 0.5
SIZE_THRESHOLD = int(WRITE_BLOCK * WRITE_FRACTION)
DEFAULT_WINDOW = 65535  # RFC 9113 default SETTINGS_INITIAL_WINDOW_SIZE.
DRIP_CLIENT = Path(__file__).with_name("drip_client.py")
CORK_CLIENT = Path(__file__).with_name("cork_client.py")
QUICK_PATH = "/drip?lead=0&hold=0"
ARMING = r"Arming cork flush in (\d+) ms"
CANCELLING = r"Cancelling cork flush"


def start_drip(ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, object], *origin_options: str) -> ATS:
    """Start the drip origin and ATS, serving it over plaintext HTTP/2 with http2_con debug lines.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param records: Extra records.
    :param origin_options: drip_origin.py options, overriding the module defaults.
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
    ats.remap_config.add_line(f"map / http://127.0.0.1:{port}/")
    origin.start()
    ats.start()
    return ats


def report_of(result: CommandResult) -> dict[str, int]:
    assert result.returncode == 0, result.output
    return {key: int(value) for key, value in re.findall(r"^(\w+)=(\d+)$", result.stdout, re.MULTILINE)}


def drip(services: ServiceFactory, ats: ATS, *options: str) -> dict[str, int]:
    """Fetch /drip with drip_client.py and return its report, checking that the whole body arrived."""
    report = report_of(services.process("client", [sys.executable, DRIP_CLIENT, str(ats.http_port), *options]).run(timeout=30))
    assert report["received"] == FIRST + REST, report
    return report


def arms(ats: ATS) -> list[int]:
    """The timeout of each cork timer armed so far."""
    return [int(re.search(ARMING, line).group(1)) for line in debug_lines(ats, ARMING)]


def cork_config(enabled: object, timeout_ms: object) -> str:
    """The debug line ATS logs when it applies the cork records."""
    return re.escape(f"cork enabled={enabled} timeout={timeout_ms} ms")


def assert_held(gap_ms: int, held_ms: int) -> None:
    """The first DATA, gap_ms after the headers, left held_ms after the origin sent it at LEAD_MS."""
    assert LEAD_MS + held_ms - EARLY_MS <= gap_ms <= LEAD_MS + held_ms + LATE_MS, (
        f"first DATA arrived {gap_ms} ms after the headers, expected ~{LEAD_MS + held_ms}"
    )


def assert_unheld(gap_ms: int) -> None:
    """The first DATA, gap_ms after the headers, was written without waiting for a LONG_MS timer."""
    assert gap_ms < LEAD_MS + LATE_MS, f"first DATA arrived {gap_ms} ms after the headers"


def assert_records(ats: ATS, enabled: object, timeout_ms: object) -> None:
    for record, value in ((CORK_ENABLED, enabled), (CORK_TIMEOUT, timeout_ms)):
        result = ats.traffic_ctl("config", "get", record)
        assert result.returncode == 0, result.output
        assert f"{record}: {value}" in result.stdout, result.output


def assert_serving(ats: ATS, services: ServiceFactory) -> None:
    """ATS is alive and logged no assertion, and a fresh connection gets a whole response."""
    assert ats.is_running, ats.process_output
    report = report_of(
        services.process("fresh-client", [sys.executable, CORK_CLIENT, str(ats.http_port), "--path", QUICK_PATH]).run(timeout=30)
    )
    assert report["received_1"] == FIRST + REST, report
    for log in (ats.traffic_out, ats.diags_log):
        text = log.read_text(errors="replace") if log.exists() else ""
        assert re.search(r"FATAL|Fatal:|failed assertion", text) is None, text


@pytest.mark.parametrize(
    "enabled, timeout_ms",
    (
        pytest.param(0, LONG_MS, id="disabled"),
        pytest.param(1, LONG_MS, id="long"),
        pytest.param(None, None, id="default"),
        pytest.param(1, 0, id="zero"),  # The next event loop pass.
    ),
)
def test_h2_cork(ats_factory: ATSFactory, services: ServiceFactory, enabled: int | None, timeout_ms: int | None) -> None:
    """The origin sends 1000 bytes, then pauses; The cork timer holds them for cork.timeout, or not at all when disabled.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param enabled: proxy.config.http2.cork.enabled, or None for the default.
    :param timeout_ms: proxy.config.http2.cork.timeout, or None for the default.
    """
    records = {record: value for record, value in ((CORK_ENABLED, enabled), (CORK_TIMEOUT, timeout_ms)) if value is not None}
    ats = start_drip(ats_factory, services, records)
    enabled = int(record_default(ats, CORK_ENABLED)) if enabled is None else enabled
    timeout_ms = int(record_default(ats, CORK_TIMEOUT)) if timeout_ms is None else timeout_ms
    wait_for_debug_lines(ats, cork_config(enabled, timeout_ms), 1)
    gap_ms = drip(services, ats)["first_data_after_headers_ms"]
    armed = arms(ats)
    if enabled:
        assert armed and set(armed) == {timeout_ms}, armed
    else:
        assert not armed, armed
    if enabled and timeout_ms == LONG_MS:
        assert_held(gap_ms, LONG_MS)
    else:
        assert_unheld(gap_ms)


def test_h2_cork_first_deadline(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """The timer is armed once: A stream that keeps running dry and refilling is written at the first deadline.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    timeout_ms = 200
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
        {CORK_TIMEOUT: timeout_ms},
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
    assert set(arms(ats)) == {timeout_ms}, arms(ats)
    # A timer re-armed at each dry point would hold the first DATA until the drip ends, drip_s later.
    assert_held(int(re.search(r"first_data_after_headers_ms=(\d+)", result.stdout).group(1)), timeout_ms)


@pytest.mark.parametrize(
    "record, enabled, timeout_ms",
    (
        pytest.param(CORK_ENABLED, 0, LONG_MS, id="enabled"),
        pytest.param(CORK_TIMEOUT, 1, 0, id="timeout"),
    ),
)
def test_h2_cork_live(ats_factory: ATSFactory, services: ServiceFactory, record: str, enabled: int, timeout_ms: int) -> None:
    """traffic_ctl config set reaches an existing session: Its next stream is not held.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param record: The record set live.
    :param enabled: proxy.config.http2.cork.enabled after the change.
    :param timeout_ms: proxy.config.http2.cork.timeout after the change.
    """
    ats = start_drip(ats_factory, services, {CORK_ENABLED: 1, CORK_TIMEOUT: LONG_MS}, "--hold", str(SHORT_HOLD_S))
    go_file = ats.run_directory / "go"
    client = services.process(
        "client",
        [sys.executable, CORK_CLIENT, str(ats.http_port), "--path", "/drip", "--path", "/drip", "--wait-file", str(go_file)],
    )
    client.start()
    client.wait_for_output("WAITING", timeout=30)
    armed_before = len(arms(ats))
    result = ats.traffic_ctl("config", "set", record, str(enabled if record == CORK_ENABLED else timeout_ms))
    assert result.returncode == 0, result.output
    wait_for_debug_lines(ats, cork_config(enabled, timeout_ms), 1)
    go_file.touch()
    report = report_of(client.wait(timeout=30))
    assert report["received_1"] == report["received_2"] == FIRST + REST, report
    assert_held(report["first_data_after_headers_ms_1"], LONG_MS)
    assert_unheld(report["first_data_after_headers_ms_2"])
    armed_after = arms(ats)[armed_before:]
    if enabled:
        assert armed_after and set(armed_after) == {timeout_ms}, armed_after
    else:
        assert not armed_after, armed_after


def test_h2_cork_invalid_startup(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Out-of-range values in records.yaml are rejected at start-up: The registered defaults apply.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drip(ats_factory, services, {CORK_ENABLED: -1, CORK_TIMEOUT: -1})
    logs = "".join(log.read_text(errors="replace") for log in (ats.traffic_out, ats.diags_log) if log.exists())
    for record in (CORK_ENABLED, CORK_TIMEOUT):
        assert f"{record} - Validity Check error" in logs, logs
    enabled, timeout_ms = record_default(ats, CORK_ENABLED), record_default(ats, CORK_TIMEOUT)
    assert_records(ats, enabled, timeout_ms)
    wait_for_debug_lines(ats, cork_config(enabled, timeout_ms), 1)


def test_h2_cork_invalid_live(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """traffic_ctl config set rejects values just outside the registered ranges and accepts the bound itself.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drip(ats_factory, services, {CORK_ENABLED: 1, CORK_TIMEOUT: 0})
    low_enabled, high_enabled = record_range(ats, CORK_ENABLED)
    low_timeout, high_timeout = record_range(ats, CORK_TIMEOUT)
    rejected = (
        (CORK_ENABLED, low_enabled - 1),
        (CORK_ENABLED, high_enabled + 1),
        (CORK_TIMEOUT, low_timeout - 1),
        (CORK_TIMEOUT, high_timeout + 1),
    )
    for record, value in rejected:
        # The RPC reports VALIDITY_CHECK_ERROR; traffic_ctl's exit status is not asserted.
        ats.traffic_ctl("config", "set", record, str(value))
    # A rejected value never reaches the record, so no update follows it; This one is the barrier.
    result = ats.traffic_ctl("config", "set", CORK_TIMEOUT, str(high_timeout))
    assert result.returncode == 0, result.output
    wait_for_debug_lines(ats, cork_config(1, high_timeout), 1)
    assert_records(ats, 1, high_timeout)
    for record, value in rejected:
        expression = f"cork enabled={value} " if record == CORK_ENABLED else f"timeout={value} ms"
        assert not debug_lines(ats, re.escape(expression)), expression


@pytest.mark.parametrize(
    "threshold_ms, timeout_ms, live",
    (
        pytest.param(200, None, False, id="mirrored"),
        pytest.param(200, LONG_MS, False, id="ignored"),
        pytest.param(None, None, False, id="unset"),
        pytest.param(200, None, True, id="mirrored-live"),
    ),
)
def test_h2_cork_write_time_threshold(
    ats_factory: ATSFactory, services: ServiceFactory, threshold_ms: int | None, timeout_ms: int | None, live: bool
) -> None:
    """The deprecated write_time_threshold, set in records.yaml or live, sets the cork timeout unless cork.timeout is set.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param threshold_ms: proxy.config.http2.write_time_threshold, or None to leave it unset.
    :param timeout_ms: proxy.config.http2.cork.timeout, or None to leave it unset.
    :param live: Set write_time_threshold with traffic_ctl after start-up rather than in records.yaml.
    """
    records: dict[str, object] = {CORK_ENABLED: 1}
    if timeout_ms is not None:
        records[CORK_TIMEOUT] = timeout_ms
    if threshold_ms is not None and not live:
        records[WRITE_TIME_THRESHOLD] = threshold_ms
    ats = start_drip(ats_factory, services, records, "--hold", "0.1")
    default_ms = int(record_default(ats, CORK_TIMEOUT))
    # A mirrored value equal to the default would prove nothing.
    assert threshold_ms != default_ms
    if live:
        wait_for_debug_lines(ats, cork_config(1, default_ms), 1)
        result = ats.traffic_ctl("config", "set", WRITE_TIME_THRESHOLD, str(threshold_ms))
        assert result.returncode == 0, result.output
    expected_ms = next(value for value in (timeout_ms, threshold_ms, default_ms) if value is not None)
    wait_for_debug_lines(ats, cork_config(1, expected_ms), 1)
    drip(services, ats)
    assert set(arms(ats)) == {expected_ms}, arms(ats)
    if threshold_ms is not None:
        # One warning, at start-up or for the live change.
        assert wait_for_file_lines(ats.diags_log, re.escape(DEPRECATED), 1).count(DEPRECATED) == 1
    else:
        assert DEPRECATED not in ats.diags_log.read_text(errors="replace")


def test_h2_cork_write_time_threshold_capped(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A write_time_threshold above cork.timeout's range is capped at the range's upper bound.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    threshold_ms = 10000
    ats = start_drip(ats_factory, services, {CORK_ENABLED: 1, WRITE_TIME_THRESHOLD: threshold_ms})
    _, high_timeout = record_range(ats, CORK_TIMEOUT)
    assert high_timeout < threshold_ms
    wait_for_debug_lines(ats, cork_config(1, high_timeout), 1)


@pytest.mark.parametrize("teardown", ("reset", "goaway"))
def test_h2_cork_teardown(ats_factory: ATSFactory, services: ServiceFactory, teardown: str) -> None:
    """Reset the stream, or send GOAWAY and close, whilst the cork timer holds its DATA; ATS keeps serving.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param teardown: reset for RST_STREAM, read until after the timer fires; goaway for GOAWAY then close.
    """
    teardown_after_s = 0.5
    margin_s = 0.5
    deadline_s = LEAD_S + LONG_MS / 1000
    ats = start_drip(ats_factory, services, {CORK_TIMEOUT: LONG_MS}, "--hold", str(SHORT_HOLD_S))
    options = [f"--{teardown}-after", str(teardown_after_s)]
    if teardown == "reset":
        options += ["--linger", str(deadline_s + margin_s)]
    report = report_of(services.process("client", [sys.executable, CORK_CLIENT, str(ats.http_port), *options]).run(timeout=30))
    # The bytes from LEAD_S were still held, until deadline_s.
    assert report[f"data_before_{teardown}_1"] == 0, report
    assert arms(ats) and set(arms(ats)) == {LONG_MS}, arms(ats)
    if teardown == "goaway":
        # Past the deadline of the timer the closed session had armed.
        time.sleep(deadline_s - teardown_after_s + margin_s)
    assert_serving(ats, services)


def test_h2_cork_ping(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A PING answered during a cork hold writes the held DATA with its ACK, long before the timer.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drip(ats_factory, services, {CORK_TIMEOUT: LONG_MS}, "--hold", str(SHORT_HOLD_S))
    report = report_of(
        services.process("client", [sys.executable, CORK_CLIENT, str(ats.http_port), "--ping-after", "0.6"]).run(timeout=30)
    )
    assert report["received_1"] == FIRST + REST, report
    # The PING ACK's flush cancelled the armed timer.
    assert debug_lines(ats, CANCELLING), "no cork timer was cancelled"
    ping_ms = report["ping_sent_after_headers_ms_1"]
    # The timer would write the bytes at LEAD_MS + LONG_MS; Unheld, they arrive at LEAD_MS, before the PING.
    assert report["ping_ack_after_headers_ms_1"] < ping_ms + 250, report
    assert ping_ms <= report["first_data_after_headers_ms_1"] < ping_ms + 250, report


def test_h2_cork_multi_stream(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A stream that ends writes the frames another stream's cork holds, long before that timer.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drip(ats_factory, services, {CORK_TIMEOUT: LONG_MS})
    report = report_of(
        services.process(
            "client",
            [
                sys.executable,
                CORK_CLIENT,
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
    # The second stream's END_STREAM flush cancelled the timer the first one armed.
    assert arms(ats) and debug_lines(ats, CANCELLING), "no cork timer was armed and cancelled"
    # Held to its own deadline, the first stream's DATA would arrive ~LONG_MS - LEAD_MS after the second stream ends.
    assert report["first_data_ms_1"] <= report["end_ms_2"] + EARLY_MS, report


def test_h2_cork_window_exhausted(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A stream that runs dry exactly as its flow-control window runs out is written at once, not held.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    # FIRST-byte WINDOW_UPDATEs average under proxy.config.http2.min_avg_window_update: ATS would reset the stream on the fifth.
    ats = start_drip(ats_factory, services, {CORK_ENABLED: 1, CORK_TIMEOUT: LONG_MS, "proxy.config.http2.min_avg_window_update": 0})
    # The first part uses the whole stream window.
    report = drip(services, ats, "--initial-window", str(FIRST))
    # Held, it would wait LONG_MS, and the peer's WINDOW_UPDATE with it.
    assert_unheld(report["first_data_after_headers_ms"])


def test_h2_cork_priority(ats_factory: ATSFactory, services: ServiceFactory) -> None:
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


def test_h2_cork_priority_trickle(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """With stream priority, a stream that runs dry is written at once, as it was before the cork timer.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    ats = start_drip(
        ats_factory, services, {"proxy.config.http2.stream_priority_enabled": 1, CORK_ENABLED: 1, CORK_TIMEOUT: LONG_MS}
    )
    report = drip(services, ats)
    # The priority path reached the dry stream.
    assert debug_lines(ats, r"No payload"), "the stream never ran dry"
    assert_unheld(report["first_data_after_headers_ms"])
