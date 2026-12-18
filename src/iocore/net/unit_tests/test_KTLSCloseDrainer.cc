/** @file

  Catch based unit tests for the ATS-managed kTLS close drainer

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

#include <catch2/catch_test_macros.hpp>

#include <cerrno>
#include <cstring>
#include <deque>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "../ktls/CloseDrainer.h"
#include "../ktls/KTLS.h"

#if TS_HAS_ATS_KTLS
#include "LoopbackPair.h"

#include <chrono>
#include <thread>
#endif

using ktls::DRAIN_MAX_INTERVAL;
using ktls::DRAIN_TICK;
using ktls::DrainDue;
using ktls::DrainEnd;
using ktls::DrainEntry;

namespace
{
constexpr ink_hrtime START    = HRTIME_SECONDS(100);
constexpr ink_hrtime TIMEOUT  = HRTIME_MSECONDS(1000);
constexpr ink_hrtime DEADLINE = START + TIMEOUT;

DrainEntry
entry(int queued)
{
  DrainEntry e{7, DEADLINE, false};
  e.previous = queued;
  return e;
}
} // namespace

TEST_CASE("kTLS close drainer: holds while TCP has bytes unacknowledged", "[ktls]")
{
  // Everything acknowledged and close_notify out: close() pushes what kTLS holds into an empty TCP, so nothing is held.
  CHECK_FALSE(ktls::drain_adopts(false, 0));
  // Bytes sent or not but unacknowledged, a pending close_notify, or a failed read hold the socket.
  CHECK(ktls::drain_adopts(false, 1));
  CHECK(ktls::drain_adopts(true, 0));
  CHECK(ktls::drain_adopts(false, -EBADF));

  DrainEntry e = ktls::drain_entry(7, START, TIMEOUT, false, 100);
  CHECK(e.deadline == DEADLINE);
  CHECK(e.previous == 100);
  CHECK(ktls::drain_due(e, START) == DrainDue::WAIT);
  REQUIRE(ktls::drain_due(e, START + DRAIN_TICK) == DrainDue::CHECK);
  CHECK(ktls::drain_entry(7, START, TIMEOUT, false, -EBADF).previous == -1);
}

TEST_CASE("kTLS close drainer: closes once TCP has had everything acknowledged", "[ktls]")
{
  DrainEntry e = entry(100);
  // Back off first: an emptied queue closes at once whatever the interval.
  CHECK(ktls::drain_step(e, 100, false, START) == DrainEnd::HOLD);
  CHECK(e.interval > DRAIN_TICK);
  CHECK(ktls::drain_step(e, 50, false, e.next_check) == DrainEnd::HOLD);
  CHECK(ktls::drain_step(e, 0, false, e.next_check) == DrainEnd::DRAINED);
  // At the first check too.
  e = ktls::drain_entry(7, START, TIMEOUT, true, 0);
  CHECK(ktls::drain_step(e, 0, false, START + DRAIN_TICK) == DrainEnd::DRAINED);
}

TEST_CASE("kTLS close drainer: deadline and due checks need no syscall", "[ktls]")
{
  DrainEntry e = entry(1000);
  CHECK(ktls::drain_due(e, START) == DrainDue::CHECK);
  e.next_check = START + DRAIN_TICK;
  CHECK(ktls::drain_due(e, START) == DrainDue::WAIT);
  CHECK(ktls::drain_due(e, START + DRAIN_TICK) == DrainDue::CHECK);
  // The deadline wins over a later next check.
  e.next_check = DEADLINE + DRAIN_MAX_INTERVAL;
  CHECK(ktls::drain_due(e, DEADLINE - 1) == DrainDue::WAIT);
  CHECK(ktls::drain_due(e, DEADLINE) == DrainDue::TIMEOUT);
}

TEST_CASE("kTLS close drainer: a stalled queue backs off, progress returns to the tick", "[ktls]")
{
  DrainEntry e   = entry(5000);
  ink_hrtime now = START;
  // No progress: the interval doubles from the tick, up to the maximum.
  ink_hrtime want = DRAIN_TICK;
  for (int i = 0; i < 8; ++i) {
    want = std::min(want * 2, DRAIN_MAX_INTERVAL);
    REQUIRE(ktls::drain_stalled(5000, e.previous));
    CHECK(ktls::drain_step(e, 5000, false, now) == DrainEnd::HOLD);
    CHECK(e.interval == want);
    CHECK(e.next_check == now + want);
    now = e.next_check;
  }
  CHECK(e.interval == DRAIN_MAX_INTERVAL);
  // A shrinking queue is progress: back to every tick, without reading the peer's state.
  CHECK_FALSE(ktls::drain_stalled(4000, e.previous));
  CHECK(ktls::drain_step(e, 4000, false, now) == DrainEnd::HOLD);
  CHECK(e.interval == DRAIN_TICK);
  CHECK(e.next_check == now + DRAIN_TICK);
  CHECK(e.previous == 4000);
}

TEST_CASE("kTLS close drainer: a reset peer is released on a stalled check", "[ktls]")
{
  DrainEntry e = entry(3000);
  CHECK(ktls::drain_step(e, 3000, true, START) == DrainEnd::PEER_GONE);
  // The peer's state counts only on a stall; callers read it only then.
  e = entry(3000);
  CHECK_FALSE(ktls::drain_stalled(2000, e.previous));
  CHECK(ktls::drain_step(e, 2000, true, START) == DrainEnd::HOLD);
  // An unknown previous reading, as after close_notify went out, is progress.
  e = entry(-1);
  CHECK_FALSE(ktls::drain_stalled(3000, e.previous));
  CHECK(ktls::drain_step(e, 3000, false, START) == DrainEnd::HOLD);
  CHECK(e.interval == DRAIN_TICK);
}

TEST_CASE("kTLS close drainer: a failed read is not drained", "[ktls]")
{
  DrainEntry e   = entry(3000);
  ink_hrtime now = START;
  CHECK_FALSE(ktls::drain_stalled(-EBADF, e.previous));
  for (int i = 0; i < 5; ++i) {
    CHECK(ktls::drain_step(e, -EBADF, false, now) == DrainEnd::HOLD);
    CHECK(e.previous == -1);
    now = e.next_check;
  }
  CHECK(e.interval == DRAIN_MAX_INTERVAL);
  // Held to the deadline.
  CHECK(ktls::drain_due(e, DEADLINE) == DrainDue::TIMEOUT);
}

TEST_CASE("kTLS close drainer: per-thread limit and evicting the oldest", "[ktls]")
{
  constexpr int THROTTLE = 30000, FDS = 1 << 20;
  const auto    share = [](int64_t budget, int threads) { return budget / ktls::DRAIN_SHARE_DIVISOR / threads; };
  CHECK(ktls::drain_limit(THROTTLE, FDS, 8) == share(THROTTLE, 8));
  CHECK(ktls::drain_limit(THROTTLE, FDS, 64) == share(THROTTLE, 64));
  // No throttle: a share of the fd limit.
  CHECK(ktls::drain_limit(0, FDS, 16) == share(FDS, 16));
  // Never below one, nor divided by zero threads.
  CHECK(ktls::drain_limit(ktls::DRAIN_SHARE_DIVISOR, FDS, 1) == 1);
  CHECK(ktls::drain_limit(ktls::DRAIN_SHARE_DIVISOR - 1, FDS, 8) == 1);
  CHECK(ktls::drain_limit(400, FDS, 0) == share(400, 1));

  std::deque<DrainEntry> entries;
  for (int fd = 10; fd < 13; ++fd) {
    CHECK_FALSE(ktls::drain_add(entries, {fd, DEADLINE, false}, 3).has_value());
  }
  REQUIRE(entries.size() == 3);
  auto evicted = ktls::drain_add(entries, {13, DEADLINE, true}, 3);
  REQUIRE(evicted.has_value());
  CHECK(evicted->fd == 10);
  evicted = ktls::drain_add(entries, {14, DEADLINE, false}, 3);
  REQUIRE(evicted.has_value());
  CHECK(evicted->fd == 11);
  REQUIRE(entries.size() == 3);
  CHECK(entries.front().fd == 12);
  CHECK(entries.back().fd == 14);
  CHECK(entries[1].notify_pending);
  // A limit of one keeps only the newest.
  std::deque<DrainEntry> one;
  CHECK_FALSE(ktls::drain_add(one, {20, DEADLINE, false}, 1).has_value());
  evicted = ktls::drain_add(one, {21, DEADLINE, false}, 1);
  REQUIRE(evicted.has_value());
  CHECK(evicted->fd == 20);
  REQUIRE(one.size() == 1);
  CHECK(one.front().fd == 21);
}

TEST_CASE("kTLS close drainer: a held socket keeps its connection counts until released", "[ktls]")
{
  // An owner whose lifetime the counts share; the group itself is never touched here.
  auto             owner = std::make_shared<int>(0);
  ktls::HeldCounts counts{std::shared_ptr<ConnectionTracker::Group>(owner, nullptr), true};
  CHECK(owner.use_count() == 2);
  const auto            *group = counts.group.get();
  std::deque<DrainEntry> entries;
  CHECK_FALSE(ktls::drain_add(entries, ktls::drain_entry(10, START, TIMEOUT, false, 100, std::move(counts)), 1).has_value());
  // Through the sweep that keeps it, and the eviction that ends it.
  ktls::drain_sweep(entries, [](DrainEntry &e) { return ktls::drain_step(e, 100, false, START) != DrainEnd::HOLD; });
  REQUIRE(entries.size() == 1);
  CHECK(entries.front().counts.group.get() == group);
  CHECK(owner.use_count() == 2);
  auto evicted = ktls::drain_add(entries, {11, DEADLINE, false}, 1);
  REQUIRE(evicted.has_value());
  CHECK(evicted->counts.group.get() == group);
  CHECK(evicted->counts.exempt);
  // Moved, never copied: one reference besides the owner's.
  CHECK(owner.use_count() == 2);
  evicted.reset();
  CHECK(owner.use_count() == 1);
}

TEST_CASE("kTLS close drainer: each end has its own log text", "[ktls]")
{
  std::set<std::string> names;
  for (DrainEnd end : {DrainEnd::HOLD, DrainEnd::DRAINED, DrainEnd::PEER_GONE, DrainEnd::NOTIFY_FAILED, DrainEnd::TIMEOUT_UNSENT,
                       DrainEnd::TIMEOUT_UNACKED, DrainEnd::EVICTED}) {
    names.insert(ktls::drain_end_name(end));
  }
  CHECK(names.size() == 7);
  // The log lines tests and operators match.
  CHECK(std::string(ktls::drain_end_name(DrainEnd::DRAINED)) == "drained");
  CHECK(std::string(ktls::drain_end_name(DrainEnd::PEER_GONE)) == "peer gone");
}

TEST_CASE("kTLS close drainer: a large population due in one tick", "[ktls]")
{
  constexpr int          N = 10000;
  std::deque<DrainEntry> entries;
  // Even fds time out, odd fds are due a check that holds them.
  for (int fd = 0; fd < N; ++fd) {
    REQUIRE_FALSE(ktls::drain_add(entries, {fd, fd % 2 == 0 ? START : DEADLINE, false}, N).has_value());
  }
  REQUIRE(entries.size() == static_cast<size_t>(N));

  std::vector<int> visited, closed;
  const size_t     removed = ktls::drain_sweep(entries, [&visited, &closed](DrainEntry &e) {
    visited.push_back(e.fd);
    if (ktls::drain_due(e, START) == DrainDue::TIMEOUT) {
      closed.push_back(e.fd);
      return true;
    }
    // TCP's queue shrinks: held, checked again next tick.
    return ktls::drain_step(e, 100, false, START) != DrainEnd::HOLD;
  });

  CHECK(removed == static_cast<size_t>(N / 2));
  REQUIRE(visited.size() == static_cast<size_t>(N));
  REQUIRE(closed.size() == static_cast<size_t>(N / 2));
  REQUIRE(entries.size() == static_cast<size_t>(N / 2));
  int wrong = 0;
  for (int i = 0; i < N; ++i) {
    wrong += visited[i] != i;
  }
  for (int i = 0; i < N / 2; ++i) {
    // Kept in order, with the update the sweep made.
    wrong +=
      closed[i] != 2 * i || entries[i].fd != 2 * i + 1 || entries[i].previous != 100 || entries[i].next_check != START + DRAIN_TICK;
  }
  CHECK(wrong == 0);

  // A full population evicts its oldest on each add: the kept odd fds first, then the new ones.
  for (int k = 0; k < N; ++k) {
    const int oldest   = k < N / 2 ? 2 * k + 1 : N + (k - N / 2);
    auto      evicted  = ktls::drain_add(entries, {N + k, DEADLINE, false}, N / 2);
    wrong             += !evicted || evicted->fd != oldest;
  }
  CHECK(wrong == 0);
  REQUIRE(entries.size() == static_cast<size_t>(N / 2));
  CHECK(entries.front().fd == N + N / 2);
  CHECK(entries.back().fd == 2 * N - 1);
}

#if TS_HAS_ATS_KTLS
TEST_CASE("kTLS close drainer: TCP's queue", "[ktls]")
{
  LoopbackPair pair;
  char         buf[100] = {};
  CHECK(ktls::unsent_bytes(pair.client) == 0);
  CHECK(ktls::queued_bytes(pair.client) == 0);

  // MSG_MORE with nothing in flight holds a partial segment: queued and unsent.
  REQUIRE(::send(pair.client, buf, sizeof(buf), MSG_MORE) == static_cast<ssize_t>(sizeof(buf)));
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  CHECK(ktls::unsent_bytes(pair.client) == static_cast<int>(sizeof(buf)));
  CHECK(ktls::queued_bytes(pair.client) == static_cast<int>(sizeof(buf)));

  // Sent and acknowledged: nothing queued.
  REQUIRE(::send(pair.client, buf, 1, 0) == 1);
  REQUIRE(readable_within(pair.server, 100));
  bool acked = false;
  for (int i = 0; i < 100 && !acked; ++i) {
    acked = ktls::queued_bytes(pair.client) == 0;
    if (!acked) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
  CHECK(acked);
  CHECK(ktls::unsent_bytes(pair.client) == 0);
  CHECK_FALSE(ktls::tcp_closed(pair.client));

  CHECK(ktls::unsent_bytes(-1) == -EBADF);
  CHECK(ktls::queued_bytes(-1) == -EBADF);
}

TEST_CASE("kTLS close drainer: a reset peer reads as closed, and is released at once", "[ktls]")
{
  LoopbackPair pair;
  // Bytes the peer never acknowledges: its receive window shut, the client keeps sending.
  int small = 4096;
  REQUIRE(::setsockopt(pair.server, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)) == 0);
  std::vector<char> chunk(65536);
  while (::send(pair.client, chunk.data(), chunk.size(), MSG_DONTWAIT | MSG_NOSIGNAL) > 0) {}
  const int before = ktls::queued_bytes(pair.client);
  REQUIRE(before > 0);
  linger reset{1, 0};
  REQUIRE(::setsockopt(pair.server, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0);
  ::close(pair.server);
  pair.server = -1;
  bool closed = false;
  for (int i = 0; i < 100 && !closed; ++i) {
    closed = ktls::tcp_closed(pair.client);
    if (!closed) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
  CHECK(closed);
  // The reset leaves the queue counts as they were, so only the peer's state releases the socket.
  const int after = ktls::queued_bytes(pair.client);
  CHECK(after > 0);
  CHECK(ktls::unsent_bytes(pair.client) > 0);
  DrainEntry e = ktls::drain_entry(pair.client, START, TIMEOUT, false, after);
  CHECK(ktls::drain_check(e, START + DRAIN_TICK) == DrainEnd::PEER_GONE);
}

namespace
{
// Read what @a fd has until it is quiet for @a quiet_ms, appending to @a out.
void
read_until_quiet(int fd, std::vector<uint8_t> &out, int quiet_ms)
{
  uint8_t buf[65536];
  while (readable_within(fd, quiet_ms)) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) {
      break;
    }
    out.insert(out.end(), buf, buf + n);
  }
}

// The length field of the last TLS record in @a stream, or -1 if the stream does not end on a record boundary.
int
last_record_length(const std::vector<uint8_t> &stream)
{
  int    last = -1;
  size_t at   = 0;
  while (at + 5 <= stream.size()) {
    const int len  = (stream[at + 3] << 8) | stream[at + 4];
    at            += 5 + len;
    last           = len;
  }
  return at == stream.size() ? last : -1;
}
} // namespace

TEST_CASE("kTLS close drainer: a close_notify that would block is sent by a later check", "[ktls]")
{
  if (ktls::stats.close_notify_sent == nullptr) {
    ktls::register_stats();
  }
  LoopbackPair pair;
  if (int err = ktls::enable_ulp(pair.client); err != 0) {
    SKIP("TCP_ULP \"tls\" unavailable: " << std::strerror(err));
  }
  // A zero key: the peer only counts records, never decrypts them.
  const uint8_t    key[16]          = {};
  const uint8_t    iv[ktls::IV_LEN] = {};
  ktls::CryptoInfo ci;
  const size_t     ci_len = ktls::build_crypto_info(ktls::Cipher::AES_128_GCM, key, iv, 0, ci);
  REQUIRE(ci_len > 0);
  if (int err = ktls::set_tx(pair.client, ci, ci_len); err != 0) {
    SKIP("TLS 1.3 AES-128-GCM TX unavailable: " << std::strerror(err));
  }

  // The peer does not read: fill the send buffer, then its slack, until even a 1-byte record gets EAGAIN. A fixed SO_SNDBUF stops
  // autotuning, so this takes a bounded number of writes.
  int sndbuf = 65536;
  REQUIRE(::setsockopt(pair.client, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) == 0);
  std::vector<char> chunk(ktls::MAX_RECORD_PAYLOAD);
  for (size_t size : {chunk.size(), size_t{1}}) {
    bool blocked = false;
    for (int i = 0; i < 200000 && !blocked; ++i) {
      if (::send(pair.client, chunk.data(), size, MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {
        REQUIRE((errno == EAGAIN || errno == EWOULDBLOCK));
        blocked = true;
      }
    }
    REQUIRE(blocked);
  }
  REQUIRE(ktls::send_close_notify_record(pair.client) == ktls::Control::WOULD_BLOCK);

  const int64_t sent = ts::Metrics::Counter::load(ktls::stats.close_notify_sent);
  DrainEntry    e{pair.client, DEADLINE, true};
  CHECK(ktls::drain_check(e, START) == DrainEnd::HOLD);
  CHECK(e.notify_pending);
  CHECK(e.next_check == START + 2 * DRAIN_TICK);
  CHECK(ts::Metrics::Counter::load(ktls::stats.close_notify_sent) == sent);

  // The peer reads, so ACKs make room: the next check sends close_notify.
  std::vector<uint8_t> stream;
  for (int i = 0; i < 100 && !ktls::write_ready(pair.client); ++i) {
    read_until_quiet(pair.server, stream, 10);
  }
  REQUIRE(ktls::write_ready(pair.client));
  CHECK(ktls::drain_check(e, e.next_check) == DrainEnd::HOLD);
  CHECK_FALSE(e.notify_pending);
  CHECK(ts::Metrics::Counter::load(ktls::stats.close_notify_sent) == sent + 1);

  // The stream ends with the alert: its body, the inner content type and a 16-byte tag.
  read_until_quiet(pair.server, stream, 50);
  CHECK(last_record_length(stream) == static_cast<int>(sizeof(ktls::CLOSE_NOTIFY_ALERT)) + 1 + 16);
}
#endif
