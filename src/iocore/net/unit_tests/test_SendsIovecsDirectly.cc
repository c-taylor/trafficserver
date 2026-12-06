/** @file

  Catch based unit tests for NetVConnection::sends_iovecs_directly()

  @section license License

  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
 */

#include "../P_SSLNetVConnection.h"
#include "../P_UnixNetVConnection.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

// Grants the test access to an SSL VC's kTLS state.
struct SendsIovecsDirectlyTestAccess {
  static ktls::ConnState &
  ktls_state(SSLNetVConnection *vc)
  {
    return vc->_ktls;
  }
};

namespace
{
constexpr bool DIRECT = true;  ///< Writes hand the write buffer's blocks to sendmsg().
constexpr bool COPIED = false; ///< Userspace TLS copies the blocks into records.

struct KTLSStateCase {
  char const            *description; ///< What the case exercises.
  ktls::ConnState::State state;       ///< The SSL VC's kTLS state.
  bool                   expected;    ///< sends_iovecs_directly().
};
} // namespace

TEST_CASE("A plaintext VC sends iovecs directly", "[sends_iovecs_directly]")
{
  auto *vc = new UnixNetVConnection();
  CHECK(vc->sends_iovecs_directly() == DIRECT);
  delete vc;
}

TEST_CASE("An SSL VC sends iovecs directly only once kTLS TX is live", "[sends_iovecs_directly][ktls]")
{
  auto const test = GENERATE(values<KTLSStateCase>({
    {"userspace TLS",   ktls::ConnState::State::OFF,           COPIED},
    {"switch deferred", ktls::ConnState::State::PENDING_FLUSH, COPIED},
    {"kTLS TX live",    ktls::ConnState::State::TX,            DIRECT},
  }));
  CAPTURE(test.description);

  auto *vc                                            = new SSLNetVConnection();
  SendsIovecsDirectlyTestAccess::ktls_state(vc).state = test.state;
  CHECK(vc->sends_iovecs_directly() == test.expected);
  SendsIovecsDirectlyTestAccess::ktls_state(vc) = {};
  delete vc;
}
