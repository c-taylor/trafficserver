/** @file

  How SSLNetVConnection slices a write pass into SSL_write calls under MSG_MORE corking.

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

#pragma once

#include <algorithm>
#include <cstdint>

/// The next SSL_write: its length, and whether it is gathered from several blocks into one buffer.
struct TLSWriteSlice {
  int64_t len;
  bool    gather;

  bool operator==(const TLSWriteSlice &) const = default;
};

/// Slice @a want bytes from a block with @a block_avail: gather what fits @a gather_size, or with @a coalesce_frame_blocks any
/// block shorter than that; otherwise write in place, capped to the block. A retry with the returned length returns the same slice.
constexpr TLSWriteSlice
tls_write_slice(int64_t block_avail, int64_t want, int64_t gather_size, bool coalesce_frame_blocks)
{
  if (block_avail < want && (coalesce_frame_blocks ? block_avail < gather_size : want <= gather_size)) {
    return {std::min(want, gather_size), true};
  }
  return {std::min(want, block_avail), false};
}

/// SSL3_RT_MAX_PLAIN_LENGTH, where the TLS library cuts a large SSL_write; a literal keeps TLS headers out of this header.
constexpr int64_t TLS_MAX_PLAINTEXT = 16384;

/// The next SSL_write under MSG_MORE corking: its length, and whether its records are sent with MSG_MORE.
struct TLSCorkSlice {
  int64_t len;
  bool    more;

  bool operator==(const TLSCorkSlice &) const = default;
};

/// Cork every SSL_write of a pass but the last; cut a last one over one record so its final record is written alone and
/// pushes, except on a retry, which must keep its length, or under @a write_more, which corks the last one whole too.
/// @a small_records leaves the write uncorked.
constexpr TLSCorkSlice
tls_cork_slice(int64_t len, int64_t total_written, int64_t towrite, bool is_retry, bool write_more, bool small_records)
{
  if (small_records) {
    return {len, false};
  }
  // A retry keeps its earlier length, which can reach past a pass since shortened.
  bool ends_pass = total_written + len >= towrite;
  if (ends_pass && !is_retry && !write_more && len > TLS_MAX_PLAINTEXT) {
    const int64_t tail  = len % TLS_MAX_PLAINTEXT;
    len                -= tail != 0 ? tail : TLS_MAX_PLAINTEXT;
    ends_pass           = false;
  }
  return {len, !ends_pass || write_more};
}
