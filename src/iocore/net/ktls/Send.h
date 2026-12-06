/** @file

  ATS-managed kTLS: record-aware MSG_MORE for the sendmsg() calls of kTLS connections, without a TLS library.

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

#include "tscore/ink_config.h"
#include "Kernel.h"

#include <cstdint>

namespace ktls
{
/// Bytes for the next kTLS sendmsg() and whether it carries MSG_MORE.
struct SendPlan {
  int64_t len;
  bool    more;
};

/// Plan a kTLS sendmsg() for @a left bytes after @a open in the open record: a push ends with one record sent without MSG_MORE,
/// and with @a hold_last every record carries MSG_MORE, the last left open.
constexpr SendPlan
plan_send(uint32_t open, int64_t left, bool hold_last)
{
  constexpr int64_t rec = MAX_RECORD_PAYLOAD;
  if (hold_last) {
    return {left, true};
  }
  const int64_t span = open + left;
  if (span <= rec) {
    return {left, false};
  }
  const int64_t last = span % rec ? span % rec : rec;
  return {left - last, true};
}

/// Whether a kTLS sendmsg() of the @a gathered bytes for @a plan carries MSG_MORE: a call short of the plan is not the pass's end.
constexpr bool
send_more(const SendPlan &plan, int64_t gathered)
{
  return plan.more || gathered < plan.len;
}

/// The open-record estimate after a sendmsg() of @a planned bytes, with or without MSG_MORE (@a more), that sent @a sent.
constexpr uint32_t
advance_open(uint32_t open, int64_t sent, int64_t planned, bool more)
{
  constexpr int64_t rec = MAX_RECORD_PAYLOAD;
  if (!more && sent == planned) {
    return 0;
  }
  return static_cast<uint32_t>((open + sent) % rec);
}

#if TS_HAS_ATS_KTLS
/// Close the open record with a zero-length type-23 cmsg when @a cmsg_flush, for a push; counts record_flush and cork_tail_push.
void push_open_record(int fd, bool cmsg_flush);
#else
inline void
push_open_record(int, bool)
{
}
#endif
} // namespace ktls
