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
"""Assertion and polling helpers for procedural Uranium tests."""

from __future__ import annotations

from pathlib import Path
import re
import socket
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .ats import ATS


def wait_for_file_lines(path: Path, expression: str, count: int, timeout: float = 10) -> str:
    """Wait until a file contains enough matching lines.

    :param path: File path to poll.
    :param expression: Regular expression matched against the file contents.
    :param count: Minimum number of required matches.
    :param timeout: Maximum number of seconds to wait.
    """

    deadline = time.monotonic() + timeout
    content = ""
    while time.monotonic() < deadline:
        if path.exists():
            content = path.read_text(errors="replace")
            if len(re.findall(expression, content, re.MULTILINE)) >= count:
                return content
        time.sleep(0.1)
    raise AssertionError(f"Expected {count} matches for {expression!r} in {path}.\n{content}")


def offset_body(length: int) -> str:
    """Return a body of 8-byte lines, each its own offset in hex, so a lost, repeated or moved range changes it.

    :param length: Body length in bytes; the last line is cut short to fit.
    """

    return "".join(f"{offset:07x}\n" for offset in range(0, length, 8))[:length]


def send_tcp(port: int, data: str | bytes, *, address: str = "127.0.0.1", timeout: float = 10) -> str:
    """Send bytes to a TCP listener and return its response.

    :param port: Destination TCP port.
    :param data: Text or bytes to send before closing the write side.
    :param address: Destination IP address or hostname.
    :param timeout: Connection and receive timeout in seconds.
    """

    payload = data.encode() if isinstance(data, str) else data
    chunks = []
    with socket.create_connection((address, port), timeout=timeout) as connection:
        connection.settimeout(timeout)
        connection.sendall(payload)
        connection.shutdown(socket.SHUT_WR)
        while chunk := connection.recv(65536):
            chunks.append(chunk)
    return b"".join(chunks).decode(errors="replace")


def wait_for_metric(ats: ATS, name: str, expected: int, timeout: float = 10) -> int:
    """Wait until an ATS metric reaches an expected value.

    :param ats: Traffic Server instance queried through traffic_ctl.
    :param name: Fully qualified metric name.
    :param expected: Metric value required for success.
    :param timeout: Maximum number of seconds to wait.
    """

    deadline = time.monotonic() + timeout
    value = 0
    output = ""
    while time.monotonic() < deadline:
        result = ats.traffic_ctl("metric", "get", name)
        output = result.output
        if result.returncode == 0:
            value = int(result.stdout.split()[-1])
            if value == expected:
                return value
        time.sleep(0.1)
    raise AssertionError(f"Expected metric {name} to reach {expected}, found {value}.\n{output}")


def debug_records(tags: str) -> dict[str, object]:
    """Records that write ATS debug lines for the given tags to traffic.out.

    :param tags: Regular expression of debug tags, matched from the start of each tag.
    """

    return {"proxy.config.diags.debug.enabled": 1, "proxy.config.diags.debug.tags": tags}


def debug_lines(ats: ATS, expression: str) -> list[str]:
    """Return the lines of traffic.out that match a regular expression.

    :param ats: Traffic Server instance started with :func:`debug_records`.
    :param expression: Regular expression searched in each line.
    """

    if not ats.traffic_out.exists():
        return []
    pattern = re.compile(expression)
    return [line for line in ats.traffic_out.read_text(errors="replace").splitlines() if pattern.search(line)]


def wait_for_debug_lines(ats: ATS, expression: str, count: int, timeout: float = 10) -> list[str]:
    """Wait until traffic.out has enough lines matching a regular expression, and return them.

    :param ats: Traffic Server instance started with :func:`debug_records`.
    :param expression: Regular expression searched in each line.
    :param count: Minimum number of matching lines.
    :param timeout: Maximum number of seconds to wait.
    """

    deadline = time.monotonic() + timeout
    lines = debug_lines(ats, expression)
    while len(lines) < count and time.monotonic() < deadline:
        time.sleep(0.1)
        lines = debug_lines(ats, expression)
    if len(lines) < count:
        raise AssertionError(f"Expected {count} lines matching {expression!r} in {ats.traffic_out}, found {len(lines)}.")
    return lines


def parse_record_description(text: str) -> dict[str, str]:
    """Parse the fields of one record from ``traffic_ctl config describe`` output, keyed by title-case field name.

    :param text: Output describing a single record.
    """

    fields = {}
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if separator:
            fields[key.strip().title()] = value.strip()
    return fields


def record_description(ats: ATS, name: str) -> dict[str, str]:
    """Describe a record as the running ATS registered it.

    :param ats: Traffic Server instance queried through traffic_ctl.
    :param name: Fully qualified record name.
    """

    result = ats.traffic_ctl("config", "describe", name)
    assert result.returncode == 0, result.output
    fields = parse_record_description(result.stdout)
    assert fields.get("Name") == name, result.output
    return fields


def record_default(ats: ATS, name: str) -> str:
    """Return a record's default value as ATS registered it.

    :param ats: Traffic Server instance queried through traffic_ctl.
    :param name: Fully qualified record name.
    """

    return record_description(ats, name)["Default Value"]


def parse_record_range(check: str) -> tuple[int, int]:
    """Parse an integer range syntax check such as ``[0-1000]``.

    :param check: The Syntax Check field of a record description.
    """

    match = re.fullmatch(r"\[(-?\d+)-(-?\d+)\]", check)
    if match is None:
        raise ValueError(f"Not an integer range: {check!r}")
    return int(match.group(1)), int(match.group(2))


def record_range(ats: ATS, name: str) -> tuple[int, int]:
    """Return the inclusive bounds of an integer record's range as ATS registered it.

    :param ats: Traffic Server instance queried through traffic_ctl.
    :param name: Fully qualified record name.
    """

    return parse_record_range(record_description(ats, name)["Syntax Check"])
