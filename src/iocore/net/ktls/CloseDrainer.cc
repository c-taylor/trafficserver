/** @file

  ATS-managed kTLS: the close drainer.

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

#include "CloseDrainer.h"
#include "KTLS.h"

namespace ktls
{
const char *
drain_end_name(DrainEnd end)
{
  switch (end) {
  case DrainEnd::HOLD:
    return "held";
  case DrainEnd::DRAINED:
    return "drained";
  case DrainEnd::PEER_GONE:
    return "peer gone";
  case DrainEnd::NOTIFY_FAILED:
    return "close_notify failed";
  case DrainEnd::TIMEOUT_UNSENT:
    return "timeout, unsent";
  case DrainEnd::TIMEOUT_UNACKED:
    return "timeout, unacked";
  case DrainEnd::EVICTED:
    return "evicted";
  }
  return "unknown";
}

std::optional<DrainEntry>
drain_add(std::deque<DrainEntry> &entries, DrainEntry e, size_t limit)
{
  std::optional<DrainEntry> evicted;
  if (!entries.empty() && entries.size() >= limit) {
    evicted = std::move(entries.front());
    entries.pop_front();
  }
  entries.push_back(std::move(e));
  return evicted;
}
} // namespace ktls

#if TS_HAS_ATS_KTLS
#include "../P_Net.h"
#include "../P_SSLConfig.h"
#include "../P_UnixNet.h"
#include "tscore/ink_sys_control.h"

#include <unistd.h>

using ts::Metrics;

namespace ktls
{
namespace
{
  DbgCtl dbg_ctl_ssl{"ssl"};

  thread_local CloseDrainer *t_drainer = nullptr;

  // Close a held socket and give back its place in the connection counts.
  void
  release(DrainEntry &e, DrainEnd end, int for_fd = -1)
  {
    if (end == DrainEnd::EVICTED) {
      Dbg(dbg_ctl_ssl, "kTLS close drainer: fd=%d closed: evicted for fd=%d", e.fd, for_fd);
    } else {
      Dbg(dbg_ctl_ssl, "kTLS close drainer: fd=%d closed: %s", e.fd, drain_end_name(end));
    }
    ::close(e.fd);
    if (e.counts.group) {
      e.counts.group->release();
      e.counts.group.reset();
    }
    Metrics::Gauge::decrement(net_rsb.connections_currently_open);
    if (e.counts.exempt) {
      Metrics::Gauge::decrement(net_rsb.per_client_connections_exempt_currently_open);
    }
  }
} // namespace

DrainEnd
drain_check(DrainEntry &e, ink_hrtime now)
{
  if (e.notify_pending) {
    switch (send_close_notify_record(e.fd)) {
    case Control::OK:
      e.notify_pending = false;
      e.previous       = -1;
      Metrics::Counter::increment(stats.close_notify_sent);
      break;
    case Control::WOULD_BLOCK:
      drain_back_off(e, now);
      return DrainEnd::HOLD;
    case Control::ERROR:
      return DrainEnd::NOTIFY_FAILED;
    }
  }
  // A reset or timed-out connection keeps its queue counts, so a stall is when to ask.
  const int  queued = queued_bytes(e.fd);
  const bool gone   = drain_stalled(queued, e.previous) && tcp_closed(e.fd);
  return drain_step(e, queued, gone, now);
}

bool
drain_and_close(int fd, ConnState &st, HeldCounts counts, bool open_record, bool cmsg_flush)
{
  // Without close_notify, as after the peer's FIN, nothing else pushes the open record. EAGAIN still closes it, behind TCP.
  if (close_flushes_record(st, open_record, cmsg_flush)) {
    if (int err = flush_record(fd); err == 0 || err == EAGAIN || err == EWOULDBLOCK) {
      Metrics::Counter::increment(stats.record_flush);
    }
  }
  // close() frees records kTLS has not handed to TCP, which it pushes then only as far as TCP has room. A timeout of 0 closes at
  // once.
  const int timeout_ms = SSLConfigParams::ktls_close_drain_timeout.load(std::memory_order_relaxed);
  if (timeout_ms == 0) {
    return false;
  }
  const int queued = queued_bytes(fd);
  // A reset or timed-out connection has nothing left to send.
  if (!drain_adopts(st.notify_pending, queued) || tcp_closed(fd)) {
    return false;
  }
  Dbg(dbg_ctl_ssl, "kTLS close drainer: fd=%d held: queued=%d notify_pending=%d", fd, queued, st.notify_pending);
  CloseDrainer::adopt(drain_entry(fd, ink_get_hrtime(), HRTIME_MSECONDS(timeout_ms), st.notify_pending, queued, std::move(counts)));
  return true;
}

CloseDrainer::CloseDrainer(EThread *t)
  : Continuation(t->mutex),
    _limit(drain_limit(net_connections_throttle, ink_get_fds_limit(), eventProcessor.thread_group[ET_NET]._count))
{
  SET_HANDLER(&CloseDrainer::tick);
  Dbg(dbg_ctl_ssl, "kTLS close drainer holds up to %zu sockets on this thread", _limit);
}

void
CloseDrainer::adopt(DrainEntry e)
{
  if (t_drainer == nullptr) {
    t_drainer = new CloseDrainer(this_ethread());
  }
  CloseDrainer *d  = t_drainer;
  const int     fd = e.fd;
  Metrics::Counter::increment(stats.close_drain_deferred);
  if (std::optional<DrainEntry> evicted = drain_add(d->_entries, std::move(e), d->_limit); evicted) {
    // The oldest held socket makes room: a stalled peer must not cost a newly closing one its records.
    Metrics::Counter::increment(stats.close_drain_overflow);
    release(*evicted, DrainEnd::EVICTED, fd);
  } else {
    Metrics::Gauge::increment(stats.close_drain_held);
  }
  if (d->_tick == nullptr) {
    d->_tick = this_ethread()->schedule_every_local(d, DRAIN_TICK);
  }
}

int
CloseDrainer::tick(int /* event ATS_UNUSED */, Event * /* e ATS_UNUSED */)
{
  const ink_hrtime now = ink_get_hrtime();
  drain_sweep(_entries, [now](DrainEntry &e) {
    DrainEnd end = DrainEnd::HOLD;
    switch (drain_due(e, now)) {
    case DrainDue::WAIT:
      break;
    case DrainDue::TIMEOUT:
      // Unsent bytes may include records; otherwise TCP has sent all it holds and was waiting for ACKs.
      end = unsent_bytes(e.fd) > 0 ? DrainEnd::TIMEOUT_UNSENT : DrainEnd::TIMEOUT_UNACKED;
      Metrics::Counter::increment(end == DrainEnd::TIMEOUT_UNSENT ? stats.close_drain_timeout_unsent :
                                                                    stats.close_drain_timeout_unacked);
      break;
    case DrainDue::CHECK:
      end = drain_check(e, now);
      break;
    }
    if (end == DrainEnd::HOLD) {
      return false;
    }
    release(e, end);
    Metrics::Gauge::decrement(stats.close_drain_held);
    return true;
  });
  if (_entries.empty() && _tick != nullptr) {
    _tick->cancel();
    _tick = nullptr;
  }
  return EVENT_DONE;
}
} // namespace ktls
#endif
