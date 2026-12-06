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
"""proxy.config.ssl.ktls.enabled where neither the TLS library nor ATS can run kTLS."""

import re
import pytest
from tools.uranium.services import ATSFactory, Curl, ServiceFactory, offset_body, wait_for_file_lines
from uranium_tests.tls.ktls.ktls_helpers import HOST, add_objects

LENGTH = 5


def test_ktls_unsupported_library(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Enabling kTLS logs an error and is ignored; connections are served.

    :param ats_factory: Proxy factory.
    :param services: Origin factory.
    :param curl: Transport-aware client.
    """
    if ats_factory.has_feature("TS_HAS_ATS_KTLS"):
        pytest.skip("ATS-managed kTLS is built")
    # OpenSSL 3 runs kTLS itself (SSL_OP_ENABLE_KTLS).
    if re.match(r"OpenSSL [3-9]", ats_factory.tls_library()):
        pytest.skip("the TLS library runs kTLS")
    origin = services.origin("origin")
    add_objects(origin, {"/obj": LENGTH})
    ats = ats_factory.create("ts", enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update({"proxy.config.ssl.ktls.enabled": 1})
    ats.allow_errors(r"kTLS configured but not supported by the TLS library")
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    origin.start()
    ats.start()
    wait_for_file_lines(ats.diags_log, r"kTLS configured but not supported by the TLS library; ignoring", 1, timeout=10)
    result = curl.run_for(ats, f"--insecure --silent --max-time 20 -H 'Host: {HOST}' https://127.0.0.1:{ats.https_port}/obj")
    assert result.returncode == 0 and result.stdout == offset_body(LENGTH), result.output
