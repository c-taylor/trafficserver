/** @file

  Catch based unit tests for TLS write slicing under MSG_MORE corking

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
#include "../TLSWriteSlice.h"

#include <catch2/catch_test_macros.hpp>

namespace
{
constexpr int64_t MAX = TLS_MAX_PLAINTEXT;
} // namespace

TEST_CASE("TLS cork slicing", "[tls_cork_slice]")
{
  SECTION("Writes before the pass's last are corked whole")
  {
    CHECK(tls_cork_slice(MAX, 0, 3 * MAX, false, false, false) == TLSCorkSlice{MAX, true});
    CHECK(tls_cork_slice(2 * MAX + 1, 0, 3 * MAX, false, false, false) == TLSCorkSlice{2 * MAX + 1, true});
  }
  SECTION("A last write of at most one record pushes")
  {
    CHECK(tls_cork_slice(1, 0, 1, false, false, false) == TLSCorkSlice{1, false});
    CHECK(tls_cork_slice(MAX, 0, MAX, false, false, false) == TLSCorkSlice{MAX, false});
    CHECK(tls_cork_slice(MAX, 2 * MAX, 3 * MAX, false, false, false) == TLSCorkSlice{MAX, false});
  }
  SECTION("A longer last write is cut to whole records, corked, leaving the final record to push")
  {
    CHECK(tls_cork_slice(MAX + 1, 0, MAX + 1, false, false, false) == TLSCorkSlice{MAX, true});
    CHECK(tls_cork_slice(1, MAX, MAX + 1, false, false, false) == TLSCorkSlice{1, false});
    CHECK(tls_cork_slice(2 * MAX, 0, 2 * MAX, false, false, false) == TLSCorkSlice{MAX, true});
    CHECK(tls_cork_slice(MAX, MAX, 2 * MAX, false, false, false) == TLSCorkSlice{MAX, false});
    CHECK(tls_cork_slice(2 * MAX + 1, 0, 2 * MAX + 1, false, false, false) == TLSCorkSlice{2 * MAX, true});
  }
  SECTION("A retry keeps its length and pushes only at the end of the pass")
  {
    CHECK(tls_cork_slice(2 * MAX + 1, 0, 2 * MAX + 1, true, false, false) == TLSCorkSlice{2 * MAX + 1, false});
    CHECK(tls_cork_slice(2 * MAX + 1, 0, 3 * MAX, true, false, false) == TLSCorkSlice{2 * MAX + 1, true});
  }
  SECTION("A retry that reaches past a shortened pass pushes")
  {
    CHECK(tls_cork_slice(2 * MAX, 0, MAX, true, false, false) == TLSCorkSlice{2 * MAX, false});
    CHECK(tls_cork_slice(2 * MAX, MAX, MAX + 1, true, false, false) == TLSCorkSlice{2 * MAX, false});
  }
  SECTION("Packet-sized records are never corked, whatever the intent")
  {
    for (bool retry : {false, true}) {
      for (bool more : {false, true}) {
        CHECK(tls_cork_slice(2 * MAX + 1, 0, 2 * MAX + 1, retry, more, true) == TLSCorkSlice{2 * MAX + 1, false});
        CHECK(tls_cork_slice(SSL_DEF_TLS_RECORD_SIZE, 0, 3 * MAX, retry, more, true) ==
              TLSCorkSlice{SSL_DEF_TLS_RECORD_SIZE, false});
      }
    }
  }
  SECTION("Under write intent the last write is corked whole, retry or not")
  {
    for (bool retry : {false, true}) {
      CHECK(tls_cork_slice(1, 0, 1, retry, true, false) == TLSCorkSlice{1, true});
      CHECK(tls_cork_slice(MAX, 0, MAX, retry, true, false) == TLSCorkSlice{MAX, true});
      CHECK(tls_cork_slice(2 * MAX + 1, 0, 2 * MAX + 1, retry, true, false) == TLSCorkSlice{2 * MAX + 1, true});
      CHECK(tls_cork_slice(MAX, 2 * MAX, 3 * MAX, retry, true, false) == TLSCorkSlice{MAX, true});
    }
    // Writes before the pass's last are unchanged.
    CHECK(tls_cork_slice(2 * MAX + 1, 0, 3 * MAX, false, true, false) == TLSCorkSlice{2 * MAX + 1, true});
  }
  SECTION("The cut grows with the last write and leaves one record or less")
  {
    int64_t previous = 0;
    int64_t bad_len  = 0;
    for (int64_t len = 1; len <= 4 * MAX + 1 && bad_len == 0; ++len) {
      const TLSCorkSlice cork = tls_cork_slice(len, 0, len, false, false, false);
      const int64_t      rest = len - cork.len;
      if (cork.len < previous || rest < 0 || rest > MAX || cork.more != (rest > 0)) {
        bad_len = len;
      }
      previous = cork.len;
    }
    CHECK(bad_len == 0);
  }
}

TEST_CASE("TLS small records", "[tls_cork_slice]")
{
  SECTION("Dynamic sizing writes packet-sized records below its byte threshold")
  {
    CHECK(tls_small_records(-1, 0));
    CHECK(tls_small_records(-1, SSL_DEF_TLS_RECORD_BYTE_THRESHOLD - 1));
    CHECK_FALSE(tls_small_records(-1, SSL_DEF_TLS_RECORD_BYTE_THRESHOLD));
    CHECK_FALSE(tls_small_records(-1, SSL_DEF_TLS_RECORD_BYTE_THRESHOLD + 1));
  }
  SECTION("A max_record_size up to the packet-sized record")
  {
    constexpr int PACKET = SSL_DEF_TLS_RECORD_SIZE;
    CHECK(tls_small_records(1, 0));
    CHECK(tls_small_records(PACKET - 1, 0));
    CHECK(tls_small_records(PACKET, SSL_DEF_TLS_RECORD_BYTE_THRESHOLD));
    CHECK_FALSE(tls_small_records(PACKET + 1, 0));
  }
  SECTION("No limit")
  {
    CHECK_FALSE(tls_small_records(0, 0));
    CHECK_FALSE(tls_small_records(0, SSL_DEF_TLS_RECORD_BYTE_THRESHOLD));
  }
}
