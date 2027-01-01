/** @file

  Catch based unit tests for TLS write slicing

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
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_range.hpp>

namespace
{
constexpr int64_t MAX          = TLS_MAX_PLAINTEXT;
constexpr int64_t GATHER       = SSL_MAX_TLS_RECORD_SIZE; // sizeof(gather_buf) in SSLNetVConnection::load_buffer_and_write()
constexpr int64_t FRAME_HEADER = 9;                       // HTTP2_FRAME_HEADER_LEN

constexpr bool GATHERED = true;  ///< The slice is copied into the gather buffer.
constexpr bool IN_PLACE = false; ///< The slice is written from its block.

// Slicing before frame-block coalescing: gather only when the whole slice fits the gather buffer.
TLSWriteSlice
base_slice(int64_t block_avail, int64_t want)
{
  if (block_avail < want && want <= GATHER) {
    return {want, GATHERED};
  }
  return {want > block_avail ? block_avail : want, IN_PLACE};
}

constexpr int64_t SIZES[] = {1, 9, 100, 4096, GATHER - 1, GATHER, MAX, MAX + 1, 4 * MAX, 64 * MAX};

struct SliceCase {
  char const   *description;           ///< What the case exercises.
  int64_t       block_avail;           ///< Bytes in the reader's current block.
  int64_t       want;                  ///< Bytes the pass has left to write.
  bool          coalesce_frame_blocks; ///< Whether the VC coalesces frame blocks.
  TLSWriteSlice expected;              ///< The slice tls_write_slice() returns.
};
} // namespace

TEST_CASE("TLS write slicing without coalescing is unchanged", "[tls_write_slice]")
{
  // HTTP/1.1, tunnels and HTTP/2 copying DATA.
  auto const block = GENERATE(from_range(SIZES));
  auto const want  = GENERATE(from_range(SIZES));
  CAPTURE(block, want);

  CHECK(tls_write_slice(block, want, GATHER, false) == base_slice(block, want));
}

TEST_CASE("TLS write slicing keeps a retry's slice", "[tls_write_slice]")
{
  auto const block    = GENERATE(from_range(SIZES));
  auto const want     = GENERATE(from_range(SIZES));
  auto const coalesce = GENERATE(false, true);
  CAPTURE(block, want, coalesce);

  // A WANT_WRITE retry passes the failed length back with the reader unmoved: same length, same buffer.
  const TLSWriteSlice first = tls_write_slice(block, want, GATHER, coalesce);
  CHECK(tls_write_slice(block, first.len, GATHER, coalesce) == first);
  // The first by-reference frame turns coalescing on, possibly between a WANT_WRITE and its retry.
  CHECK(tls_write_slice(block, first.len, GATHER, !coalesce) == first);
}

TEST_CASE("TLS write slicing gathers short frame blocks on request", "[tls_write_slice]")
{
  auto const test = GENERATE(values<SliceCase>({
    {"frame header gathered with its payload", FRAME_HEADER, 64 * MAX, true,  {GATHER, GATHERED}      },
    {"frame header alone without coalescing",  FRAME_HEADER, 64 * MAX, false, {FRAME_HEADER, IN_PLACE}},
    {"block of the gather size in place",      GATHER,       64 * MAX, true,  {GATHER, IN_PLACE}      },
    {"large block in place",                   4 * MAX,      MAX,      true,  {MAX, IN_PLACE}         },
  }));
  CAPTURE(test.description, test.block_avail, test.want, test.coalesce_frame_blocks);

  CHECK(tls_write_slice(test.block_avail, test.want, GATHER, test.coalesce_frame_blocks) == test.expected);
}
