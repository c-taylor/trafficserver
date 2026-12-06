/** @file

  ATS-managed kTLS: the interface the net code uses; where ATS kTLS is not built, the inline no-ops below stand in for the
  implementations in BoringSSL.cc.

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

typedef struct ssl_st SSL;

namespace ktls
{
/// A connection's kTLS TX state, kept by its SSLNetVConnection.
struct ConnState {
  enum class State : uint8_t { OFF, PENDING_FLUSH, TX };
  State    state          = State::OFF;
  bool     must_close     = false; ///< BoringSSL wrote after the switch: close without sending.
  bool     explained      = false; ///< The msg callback saw that write.
  bool     notify_sent    = false; ///< close_notify went out.
  bool     notify_pending = false; ///< close_notify hit WOULD_BLOCK.
  uint8_t  flush_attempts = 0;
  uint64_t sink_seen      = 0; ///< Bytes BoringSSL wrote to the sink.
};

/// Whether the kTLS write path must refuse application data: after a forced close, and once close_notify went out or is queued.
constexpr bool
writes_refused(const ConnState &st)
{
  return st.must_close || st.notify_sent || st.notify_pending;
}

/// After a BoringSSL call on a switched connection: mark @a st MUST_CLOSE, counted once, if BoringSSL wrote to the sink.
inline void
reconcile(ConnState &st)
{
  if ((st.sink_seen == 0 && !st.explained) || st.must_close) {
    return;
  }
  ts::Metrics::Counter::increment(st.explained ? stats.close_forced : stats.close_unexpected_bssl_write);
  st.must_close = true;
}

/// Connection facts try_enable_tx() cannot read from the SSL.
struct SwitchInput {
  bool    inbound    = false;
  bool    tunnel     = false; ///< Blind tunnel, SNI routing or QMUX.
  int64_t redo_write = 0;     ///< A pending SSL_write retry.
};

/// What try_enable_tx() did.
struct Switched {
  bool on = false; ///< TX is in the kernel.
};

#if TS_HAS_ATS_KTLS
/// Move TX to the kernel after the handshake if @a ssl is eligible and the kernel can; otherwise @a st stays OFF, or PENDING_FLUSH
/// to retry.
Switched try_enable_tx(SSL *ssl, int fd, const SwitchInput &in, ConnState &st);

/// Best-effort close_notify as a kernel control record: never after a forced close, nor once it went out or would block.
void send_close_notify(int fd, ConnState &st);
#else
inline Switched
try_enable_tx(SSL *, int, const SwitchInput &, ConnState &)
{
  return {};
}

inline bool
write_ready(int)
{
  return false;
}

inline void
send_close_notify(int, ConnState &)
{
}
#endif
} // namespace ktls
