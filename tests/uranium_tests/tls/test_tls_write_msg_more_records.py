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
"""MSG_MORE corking leaves HTTP/1.1 TLS record framing unchanged, and close_notify still ends a response."""

import hashlib
import json
import sys
from pathlib import Path

import pytest
from tools.uranium.services import ATS, ATSFactory, ServiceFactory, offset_body
from uranium_tests.tls.msg_more_common import configure_ats, configure_origin

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="MSG_MORE is Linux-only")

CLIENT = Path(__file__).with_name("tls_record_log_client.py")
HOST = "record.example"
# One record, a few, and many ending in a short one.
LENGTHS = {"/small": 100, "/medium": 60000, "/large": 1024 * 1024 + 123}
SAMPLES = 3
STALL_S = 1.0  # A stall guard only: the close that follows close_notify pushes anything held with the FIN.


def fetch(services: ServiceFactory, ats: ATS, name: str, path: str, *options: str) -> dict:
    result = services.process(name, [sys.executable, CLIENT, str(ats.https_port), path, "--host", HOST, *options]).run(timeout=60)
    assert result.returncode == 0, result.output
    report = json.loads(result.stdout.strip().splitlines()[-1])
    expected = hashlib.sha256(offset_body(LENGTHS[path]).encode()).hexdigest()
    assert report["body_len"] == LENGTHS[path] and report["sha256"] == expected, {k: v for k, v in report.items() if k != "records"}
    return report


def test_tls_h1_record_framing(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """HTTP/1.1 cache hits have the same record lengths whatever write_msg_more is.

    Pass boundaries depend on timing, so each configuration is sampled SAMPLES times and must share a sequence with the baseline;
    a framing change would alter every sample.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    """
    origin = configure_origin(services, LENGTHS, HOST)
    origin.start()
    configs = {f"ts-more{more}": {"proxy.config.ssl.server.write_msg_more": more} for more in (0, 1)}
    sequences: dict[str, dict[str, set[tuple[int, ...]]]] = {}
    for name, records in configs.items():
        ats = configure_ats(ats_factory, origin, records, name)
        ats.start()
        sequences[name] = {}
        for path in LENGTHS:
            fetch(services, ats, f"{name}-fill{path.replace('/', '-')}", path)
            sequences[name][path] = {
                tuple(fetch(services, ats, f"{name}-hit{path.replace('/', '-')}-{i}", path)["plaintext_lengths"])
                for i in range(SAMPLES)
            }
        ats.stop()
    baseline = sequences["ts-more0"]
    for name, by_path in sequences.items():
        for path, seen in by_path.items():
            assert seen & baseline[path], f"{name} {path}: {sorted(seen)} vs baseline {sorted(baseline[path])}"


@pytest.mark.parametrize("path", tuple(LENGTHS))
def test_tls_close_notify_ends_response(ats_factory: ATSFactory, services: ServiceFactory, path: str) -> None:
    """Under write_msg_more, close_notify follows the last data record and ends a Connection: close response.

    The close pushes anything corked with its FIN, so this cannot see a held tail; test_tls_write_msg_more_no_held_tail can.

    :param ats_factory: Proxy factory.
    :param services: Origin and client factory.
    :param path: Object fetched with Connection: close.
    """
    origin = configure_origin(services, LENGTHS, HOST)
    origin.start()
    ats = configure_ats(ats_factory, origin, {"proxy.config.ssl.server.write_msg_more": 1})
    ats.start()
    for attempt in ("origin", "cache"):
        report = fetch(services, ats, f"close-{attempt}", path, "--close")
        assert report["ended"] == "close_notify", report["ended"]
        gap = (report["close_notify_ms"] - report["last_data_ms"]) / 1000
        assert gap < STALL_S, f"{path} ({attempt}): close_notify {gap:.3f} s after the last data record"
