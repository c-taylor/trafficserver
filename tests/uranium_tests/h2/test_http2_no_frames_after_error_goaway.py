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

from pathlib import Path
import sys

import pytest

from tools.uranium.services import ATS, ATSFactory, ProcessService, ServiceFactory, wait_for_file_lines

TEST_DIRECTORY = Path(__file__).parent

# The GOAWAY error code each trigger causes, and how ATS logs it: A frame
# header error is found before frame processing, which logs nothing.
TRIGGER_ERRORS = {
    "settings": (3, r"HTTP/2 connection error code=0x03 .*recv settings bad initial window size"),
    "window-update": (3, r"HTTP/2 connection error code=0x03 .*window update too big"),
    "frame-size": (6, None),
    "frame-size-after-shutdown": (6, None),
}
# The triggers whose response ATS shuts down gracefully first.
SHUTDOWN_TRIGGERS = ("none", "frame-size-after-shutdown")


def configure_ats(ats_factory: ATSFactory, *, origin_port: int, trigger: str, stream_priority_enabled: int) -> ATS:
    """Proxy the client's origin over HTTP/2 with the client's error allowed.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param origin_port: Port the client's origin listens on.
    :param trigger: The connection error the client causes, or none for a graceful shutdown.
    :param stream_priority_enabled: The proxy.config.http2.stream_priority_enabled value.
    """

    ats = ats_factory.create("ts", enable_tls=True, enable_cache=False)
    ats.add_default_ssl_files()
    ats.records.update({"proxy.config.http2.stream_priority_enabled": stream_priority_enabled})
    remap = f"map / http://127.0.0.1:{origin_port}"
    if trigger in TRIGGER_ERRORS and TRIGGER_ERRORS[trigger][1]:
        ats.allow_errors(TRIGGER_ERRORS[trigger][1])
    if trigger in SHUTDOWN_TRIGGERS:
        if not ats.plugin_exists("header_rewrite.so"):
            pytest.skip("header_rewrite.so is not installed")
        rule = TEST_DIRECTORY / "rules" / "graceful_shutdown.conf"
        ats.copy_to_config(rule)
        remap += f" @plugin=header_rewrite.so @pparam={ats.config_directory / rule.name}"
    ats.remap_config.add_line(remap)
    return ats


def configure_client(services: ServiceFactory, *, ats: ATS, origin_port: int, trigger: str) -> ProcessService:
    """Build the frame-level HTTP/2 client that also runs the origin.

    :param services: Factory owning support services and their cleanup.
    :param ats: Test-local ats configured by the test.
    :param origin_port: Port the client's origin listens on.
    :param trigger: The connection error the client causes, or none for a graceful shutdown.
    """

    return services.process(
        "client",
        (
            sys.executable,
            TEST_DIRECTORY / "goaway_frames_client.py",
            str(ats.https_port),
            str(origin_port),
            f"--trigger={trigger}",
        ),
    )


@pytest.mark.parametrize("stream_priority_enabled", (0, 1), ids=("fifo", "priority"))
@pytest.mark.parametrize("trigger", ("settings", "window-update", "frame-size", "frame-size-after-shutdown", "none"))
def test_http2_no_frames_after_error_goaway(
    trigger: str, stream_priority_enabled: int, ats_factory: ATSFactory, services: ServiceFactory
) -> None:
    """Nothing follows the GOAWAY for a connection error; a graceful GOAWAY still drains.

    RFC 9113 section 5.4.1 requires an endpoint that sends GOAWAY for a
    connection error to close the connection. The client causes the error
    while ATS streams a large body with every window open, so DATA for the
    stream is still being queued when the GOAWAY is. A connection error after
    a graceful shutdown's second GOAWAY still gets its own GOAWAY.

    :param trigger: The connection error the client causes, or none for a graceful shutdown.
    :param stream_priority_enabled: The proxy.config.http2.stream_priority_enabled value.
    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """
    origin_port = services.allocate_port()
    ats = configure_ats(ats_factory, origin_port=origin_port, trigger=trigger, stream_priority_enabled=stream_priority_enabled)
    client = configure_client(services, ats=ats, origin_port=origin_port, trigger=trigger)

    ats.start()
    result = client.run(timeout=60)
    assert result.returncode == 0, result.output
    if trigger in TRIGGER_ERRORS:
        error_code, diags_line = TRIGGER_ERRORS[trigger]
        assert f"GOAWAY error_code={error_code} " in result.stdout, result.output
        assert "frames after GOAWAY: 0" in result.stdout, result.output
        if diags_line:
            wait_for_file_lines(ats.diags_log, diags_line, 1)
    else:
        assert "response completed after GOAWAY" in result.stdout, result.output
