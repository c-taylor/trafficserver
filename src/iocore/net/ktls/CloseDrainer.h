/** @file

  ATS-managed kTLS: the close drainer, which holds closed sockets until the kernel has sent their records.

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

#include "iocore/eventsystem/EventSystem.h"
#include "tscore/ink_config.h"
#include "KTLS.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>

namespace ktls
{
/// The drainer's tick, and the shortest interval between checks of one socket.
constexpr ink_hrtime DRAIN_TICK = HRTIME_MSECONDS(5);
/// The longest interval between checks of a socket that makes no progress.
constexpr ink_hrtime DRAIN_MAX_INTERVAL = HRTIME_MSECONDS(100);
/// Of proxy.config.net.connections_throttle, or of the fd limit without one, the share the drainers of all net threads may hold.
constexpr int DRAIN_SHARE_DIVISOR = 4;

/// A held socket.
struct DrainEntry {
  int        fd;
  ink_hrtime deadline;
  bool       notify_pending;  ///< close_notify still to send.
  int        previous   = -1; ///< queued_bytes() at the last check; -1 makes the next check count as progress.
  ink_hrtime interval   = DRAIN_TICK;
  ink_hrtime next_check = 0;
  HeldCounts counts{};
};

/// Why the drainer closes a socket, or HOLD to keep it.
enum class DrainEnd : uint8_t { HOLD, DRAINED, PEER_GONE, NOTIFY_FAILED, TIMEOUT_UNSENT, TIMEOUT_UNACKED, EVICTED };

/// The log text for @a end.
const char *drain_end_name(DrainEnd end);

/// Whether a closing socket is held: while close_notify is pending, or while TCP holds bytes until they are acknowledged
/// (@a queued, SIOCOUTQ), as kTLS can hold a record back until an ACK makes room. With nothing queued, close() pushes whatever
/// kTLS holds into an empty TCP. A failed read (-errno) holds.
constexpr bool
drain_adopts(bool notify_pending, int queued)
{
  return notify_pending || queued != 0;
}

/// The entry for @a fd taken at @a now with @a queued bytes in TCP.
inline DrainEntry
drain_entry(int fd, ink_hrtime now, ink_hrtime timeout, bool notify_pending, int queued, HeldCounts counts = {})
{
  DrainEntry e{fd, now + timeout, notify_pending};
  e.previous   = queued >= 0 ? queued : -1;
  e.next_check = now + DRAIN_TICK;
  e.counts     = std::move(counts);
  return e;
}

enum class DrainDue : uint8_t { WAIT, CHECK, TIMEOUT };

/// Whether @a e times out, is due a check, or waits, at @a now; no syscall.
constexpr DrainDue
drain_due(const DrainEntry &e, ink_hrtime now)
{
  return now >= e.deadline ? DrainDue::TIMEOUT : now >= e.next_check ? DrainDue::CHECK : DrainDue::WAIT;
}

/// Whether a check that read @a queued after @a previous made no progress, so the peer's state is worth a syscall.
constexpr bool
drain_stalled(int queued, int previous)
{
  return queued > 0 && previous >= 0 && queued >= previous;
}

/// Back off @a e after a check without progress: double its interval, up to DRAIN_MAX_INTERVAL.
constexpr void
drain_back_off(DrainEntry &e, ink_hrtime now)
{
  e.interval   = std::min(e.interval * 2, DRAIN_MAX_INTERVAL);
  e.next_check = now + e.interval;
}

/// Apply a check to @a e: @a queued is queued_bytes() or -errno, @a peer_gone the peer's state, read only when drain_stalled();
/// returns HOLD, DRAINED once TCP has had everything acknowledged, or PEER_GONE. No syscall.
constexpr DrainEnd
drain_step(DrainEntry &e, int queued, bool peer_gone, ink_hrtime now)
{
  const int previous = e.previous;
  e.previous         = queued;
  if (queued == 0) {
    return DrainEnd::DRAINED;
  }
  if (queued < 0) {
    // A failed read is not drained: held to the deadline.
    e.previous = -1;
    drain_back_off(e, now);
    return DrainEnd::HOLD;
  }
  if (drain_stalled(queued, previous)) {
    if (peer_gone) {
      return DrainEnd::PEER_GONE;
    }
    drain_back_off(e, now);
    return DrainEnd::HOLD;
  }
  e.interval   = DRAIN_TICK;
  e.next_check = now + DRAIN_TICK;
  return DrainEnd::HOLD;
}

/// Sockets one thread may hold: the DRAIN_SHARE_DIVISOR share of proxy.config.net.connections_throttle, or of @a fds_limit without
/// one, divided by @a threads ET_NET threads; at least 1.
constexpr size_t
drain_limit(int throttle, int64_t fds_limit, int threads)
{
  const int64_t budget = throttle > 0 ? throttle : fds_limit;
  return static_cast<size_t>(std::max<int64_t>(1, budget / DRAIN_SHARE_DIVISOR / std::max(1, threads)));
}

/// Append @a e to @a entries, oldest first; returns the oldest entry, removed to keep @a limit. O(1).
std::optional<DrainEntry> drain_add(std::deque<DrainEntry> &entries, DrainEntry e, size_t limit);

/// Call @a done once on each entry of @a entries, oldest first, and remove those it returns true for, keeping the order; one pass.
template <typename Done>
size_t
drain_sweep(std::deque<DrainEntry> &entries, Done &&done)
{
  // remove_if, but @a done may update the entries it keeps.
  auto keep = entries.begin();
  for (auto it = entries.begin(); it != entries.end(); ++it) {
    if (!done(*it)) {
      if (keep != it) {
        *keep = std::move(*it);
      }
      ++keep;
    }
  }
  const size_t removed = entries.end() - keep;
  entries.erase(keep, entries.end());
  return removed;
}

#if TS_HAS_ATS_KTLS
/// One check of @a e at @a now: sends a pending close_notify, then reads TCP's queue, and the peer's state only on a stall.
DrainEnd drain_check(DrainEntry &e, ink_hrtime now);
#endif

/// A per-thread holder for kTLS sockets whose records close() would free: it closes each once TCP has had everything
/// acknowledged, when the peer has gone, or at proxy.config.ssl.ktls.close_drain_timeout. A held socket stays counted against
/// the connection limits until then.
class CloseDrainer : public Continuation
{
public:
  /// Take @a e on this thread; when the drainer is full, the oldest held socket is closed to make room.
  static void adopt(DrainEntry e);

private:
  explicit CloseDrainer(EThread *t);
  int tick(int event, Event *e);

  std::deque<DrainEntry> _entries;
  size_t                 _limit = 1;
  Event                 *_tick  = nullptr;
};
} // namespace ktls
