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
"""Whether this host and ATS's OpenSSL can run library-native kTLS."""

import re
import shutil
import socket
import subprocess
from pathlib import Path

TCP_ULP = 31  # include/uapi/linux/tcp.h


def kernel_has_ulp() -> bool:
    """Whether a TCP socket here can take the TLS ULP; the setsockopt loads tls.ko on demand, as OpenSSL's does."""
    with socket.create_server(("127.0.0.1", 0)) as listener, socket.create_connection(listener.getsockname()) as client:
        try:
            client.setsockopt(socket.IPPROTO_TCP, TCP_ULP, b"tls")
        except OSError:
            return False
    return True


def openssl_release(version: str) -> tuple[int, int] | None:
    """Major and minor version from an "OpenSSL x.y.z ..." version string."""
    match = re.match(r"OpenSSL (\d+)\.(\d+)\.", version)
    return (int(match.group(1)), int(match.group(2))) if match else None


def linked_libssl(binary: Path) -> Path | None:
    """The libssl file the dynamic loader resolves for @a binary, or None when it links none dynamically."""
    if shutil.which("ldd") is None:
        return None
    result = subprocess.run(("ldd", str(binary)), capture_output=True, text=True, check=False)
    found = re.search(r"^\s*libssl\.so\S*\s+=>\s+(/\S+)", result.stdout, re.MULTILINE)
    return Path(found.group(1)).resolve() if found else None


def libssl_has_ktls(traffic_server: Path) -> bool:
    """Whether the openssl CLI loads traffic_server's libssl and was built with kTLS (its s_server offers -ktls)."""
    cli = shutil.which("openssl")
    if cli is None or (library := linked_libssl(traffic_server)) is None or linked_libssl(Path(cli)) != library:
        return False
    usage = subprocess.run((cli, "s_server", "-help"), capture_output=True, text=True, check=False)
    return "-ktls" in usage.stdout + usage.stderr
