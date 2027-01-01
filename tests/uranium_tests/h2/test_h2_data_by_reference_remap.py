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
"""proxy.config.http2.write_data_by_reference per remap rule: each DATA frame follows its stream's transaction."""

import re
import sys
from pathlib import Path

import pytest
from tools.uranium.services import ATSFactory, CommandResult, ServiceFactory, debug_lines, debug_records, wait_for_metric

RECORD = "proxy.config.http2.write_data_by_reference"
FIRST = 65536
REST = 65536  # Full DATA frames, at least the default by-reference minimum payload each.
PATH = "/drip?lead=0&hold=0"
FLUSH_TIMER_CLIENT = Path(__file__).with_name("flush_timer_client.py")
DATA_LINE = re.compile(r"\[\d+\] \[(\d+)\] Send a DATA frame .* by_reference: (\d+)")
SESSIONS = "proxy.process.http2.data_by_reference_sessions"


def report_of(result: CommandResult) -> dict[str, int]:
    assert result.returncode == 0, result.output
    return {key: int(value) for key, value in re.findall(r"^(\w+)=(\d+)$", result.stdout, re.MULTILINE)}


@pytest.mark.parametrize(
    "global_mode, override_mode", ((0, 1), (1, 0), (0, 2)), ids=("override-on", "override-off", "override-direct")
)
def test_h2_data_by_reference_remap(
    ats_factory: ATSFactory, services: ServiceFactory, global_mode: int, override_mode: int
) -> None:
    """Two streams in turn on one connection, one per remap rule: each writes its DATA in its own rule's mode.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param global_mode: proxy.config.http2.write_data_by_reference in records.yaml, for /drip.
    :param override_mode: the value conf_remap sets for /override/drip; 2 references here too, as h2c sends iovecs directly.
    """
    port = services.allocate_port()
    origin = services.process(
        "origin",
        [sys.executable, Path(__file__).with_name("drip_origin.py"), str(port), "--first", str(FIRST), "--rest", str(REST)],
        ready_port=port,
    )
    ats = ats_factory.create("ts", enable_cache=False)
    assert ats.plugin_exists("conf_remap.so"), "conf_remap.so is required"
    ats.records.update(
        {"proxy.config.http.server_ports": f"{ats.http_port}:proto=http2", RECORD: global_mode, **debug_records("http2_con")}
    )
    ats.remap_config.add_line(
        f"map http://drip.example/override/ http://127.0.0.1:{port}/ @plugin=conf_remap.so @pparam={RECORD}={override_mode}"
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{port}/")
    origin.start()
    ats.start()

    report = report_of(
        services.process(
            "client", [sys.executable, FLUSH_TIMER_CLIENT, str(ats.http_port), "--path", PATH, "--path", f"/override{PATH}"]
        ).run(timeout=30)
    )
    assert report["received_1"] == report["received_2"] == FIRST + REST, report

    modes: dict[int, set[int]] = {}
    for line in debug_lines(ats, DATA_LINE.pattern):
        match = DATA_LINE.search(line)
        modes.setdefault(int(match.group(1)), set()).add(int(match.group(2)))
    # The client's first stream is 1 and its second 3.
    assert modes == {1: {global_mode}, 3: {override_mode}}, modes
    # One session, which wrote one stream by reference.
    wait_for_metric(ats, SESSIONS, 1, timeout=5)
