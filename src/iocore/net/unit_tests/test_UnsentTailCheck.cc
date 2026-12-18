/** @file

  Catch based unit tests for the unsent tail check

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

#include "../P_UnixNetVConnection.h"
#include "../UnsentTailCheck.h"

#include "LoopbackPair.h"

#include <catch2/catch_test_macros.hpp>

#if defined(__linux__)
#include <chrono>
#include <thread>

TEST_CASE("held_tail_bytes finds a sub-MSS tail with nothing in flight", "[unsent_tail]")
{
  constexpr int LEN = 100;
  LoopbackPair  pair;
  char          buf[LEN] = {};

  CHECK(UnsentTailCheck::held_tail_bytes(pair.client) == 0);
  REQUIRE(send(pair.client, buf, sizeof(buf), MSG_MORE) == LEN);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  CHECK(UnsentTailCheck::held_tail_bytes(pair.client) == LEN);

  REQUIRE(push_corked_tail(pair.client) == 0);
  REQUIRE(readable_within(pair.server, 100));
  CHECK(recv(pair.server, buf, sizeof(buf), 0) == LEN);
  CHECK(UnsentTailCheck::held_tail_bytes(pair.client) == 0);
}
#endif

TEST_CASE("held_tail_bytes is 0 without a TCP socket", "[unsent_tail]")
{
  CHECK(UnsentTailCheck::held_tail_bytes(-1) == 0);
}
