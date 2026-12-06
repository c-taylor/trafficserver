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
"""ATS-managed kTLS is built and the kernel can run it where a job expects both, so the kTLS tests that skip without them cannot
all skip unnoticed."""

import os
import pytest
from tools.uranium.services import ATSFactory
from uranium_tests.tls.openssl_ktls import kernel_has_ulp

EXPECT = "ATS_URTEST_EXPECT_ATS_KTLS"


@pytest.mark.skipif(os.environ.get(EXPECT) != "1", reason=f"set {EXPECT}=1 where ATS-managed kTLS must be built and run")
def test_ats_ktls_built(ats_factory: ATSFactory) -> None:
    """traffic_layout lists TS_HAS_ATS_KTLS as built, and the kernel takes the TLS ULP.

    :param ats_factory: Proxy factory.
    """
    assert ats_factory.has_feature("TS_HAS_ATS_KTLS"), (
        "TS_HAS_ATS_KTLS is off: configure found no Linux TLS 1.3 kTLS UAPI, no BoringSSL, "
        "no bssl::SSL_get_traffic_secrets, or ENABLE_ATS_KTLS=OFF"
    )
    assert kernel_has_ulp(), "the kernel takes no TLS ULP (CONFIG_TLS), so every kTLS test would skip"
