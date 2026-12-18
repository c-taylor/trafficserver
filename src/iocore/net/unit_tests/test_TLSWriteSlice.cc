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
constexpr int64_t MAX    = TLS_MAX_PLAINTEXT;
constexpr int64_t GATHER = SSL_MAX_TLS_RECORD_SIZE; // sizeof(gather_buf) in SSLNetVConnection::load_buffer_and_write()

// Slicing before frame-block coalescing: gather only when the whole slice fits the gather buffer.
TLSWriteSlice
base_slice(int64_t block_avail, int64_t want)
{
  if (block_avail < want && want <= GATHER) {
    return {want, true};
  }
  return {want > block_avail ? block_avail : want, false};
}

constexpr int64_t SIZES[] = {1, 9, 100, 4096, GATHER - 1, GATHER, MAX, MAX + 1, 4 * MAX, 64 * MAX};
} // namespace

TEST_CASE("TLS write slicing", "[tls_write_slice]")
{
  for (int64_t block : SIZES) {
    for (int64_t want : SIZES) {
      // Without frame-block coalescing (HTTP/1.1, tunnels, HTTP/2 copying DATA), slicing is unchanged.
      CHECK(tls_write_slice(block, want, GATHER, false) == base_slice(block, want));
      // A WANT_WRITE retry passes the failed length back with the reader unmoved: same length, same buffer.
      for (bool coalesce : {false, true}) {
        const TLSWriteSlice first = tls_write_slice(block, want, GATHER, coalesce);
        CHECK(tls_write_slice(block, first.len, GATHER, coalesce) == first);
        // The first by-reference frame turns coalescing on, possibly between a WANT_WRITE and its retry.
        CHECK(tls_write_slice(block, first.len, GATHER, !coalesce) == first);
      }
    }
  }

  constexpr int64_t HEADER = 9; // HTTP2_FRAME_HEADER_LEN
  // HTTP/2 by reference: a frame header is gathered with its payload into one record.
  CHECK(tls_write_slice(HEADER, 64 * MAX, GATHER, true) == TLSWriteSlice{GATHER, true});
  CHECK(tls_write_slice(HEADER, 64 * MAX, GATHER, false) == TLSWriteSlice{HEADER, false});
  // A block of the gather size or more is written in place either way.
  CHECK(tls_write_slice(GATHER, 64 * MAX, GATHER, true) == TLSWriteSlice{GATHER, false});
  CHECK(tls_write_slice(4 * MAX, MAX, GATHER, true) == TLSWriteSlice{MAX, false});
}

TEST_CASE("TLS write slicing under corking", "[tls_write_slice][tls_cork_slice]")
{
  // A WANT_WRITE retry passes the corked length back with the reader unmoved: same slice, same buffer, same length.
  for (int64_t block : SIZES) {
    for (int64_t want : SIZES) {
      for (bool coalesce : {false, true}) {
        for (bool more : {false, true}) {
          const TLSWriteSlice first = tls_write_slice(block, want, GATHER, coalesce);
          const TLSCorkSlice  cork  = tls_cork_slice(first.len, 0, first.len, false, more, false);
          const TLSWriteSlice redo  = tls_write_slice(block, cork.len, GATHER, coalesce);
          CHECK(redo == TLSWriteSlice{cork.len, first.gather});
          CHECK(tls_cork_slice(redo.len, 0, first.len, true, more, false).len == cork.len);
        }
      }
    }
  }
}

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
