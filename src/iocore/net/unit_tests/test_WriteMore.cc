/** @file

  Catch based unit tests for write intent and plaintext MSG_MORE corking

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
#include "../P_UnixNetVConnection.h"
#include "iocore/eventsystem/IOBuffer.h"

#include "LoopbackPair.h"

#include <catch2/catch_test_macros.hpp>

#if defined(__linux__)
#include <chrono>
#include <thread>
#endif

// Grants the test access to the cork state of a VC.
struct WriteMoreTestAccess {
  static bool
  corks(UnixNetVConnection *vc)
  {
    return vc->_cork_mode() == UnixNetVConnection::CorkMode::PLAIN;
  }
  static bool
  corks_ktls(UnixNetVConnection *vc)
  {
    return vc->_cork_mode() == UnixNetVConnection::CorkMode::KTLS;
  }
  static uint32_t &
  ktls_open(UnixNetVConnection *vc)
  {
    return vc->_ktls_open;
  }
  static bool &
  ktls_cmsg_flush(UnixNetVConnection *vc)
  {
    return vc->_ktls_cmsg_flush;
  }
  static ktls::ConnState &
  ktls_state(SSLNetVConnection *vc)
  {
    return vc->_ktls;
  }
  static bool &
  ktls_cork(SSLNetVConnection *vc)
  {
    return vc->_ktls_cork;
  }
  static void
  latch(UnixNetVConnection *vc)
  {
    vc->_latch_write_msg_more();
  }
  static bool &
  plain_msg_more(UnixNetVConnection *vc)
  {
    return vc->_plain_msg_more;
  }
  static bool &
  corked_tail(UnixNetVConnection *vc)
  {
    return vc->_write_corked_tail;
  }
  static bool &
  tcp_more_enabled(SSLNetVConnection *vc)
  {
    return vc->_tcp_more_enabled;
  }
};

using Access = WriteMoreTestAccess;

namespace
{
// Sets proxy.config.net.write_msg_more as Net.cc does, and restores it.
struct NetWriteMsgMore {
  explicit NetWriteMsgMore(bool value) { net_write_msg_more.store(value, std::memory_order_relaxed); }
  ~NetWriteMsgMore() { net_write_msg_more.store(false, std::memory_order_relaxed); }
};

void
set_family(UnixNetVConnection *vc, sa_family_t family)
{
  vc->con.addr.sa.sa_family = family;
}
} // namespace

TEST_CASE("plaintext MSG_MORE", "[write_more]")
{
  constexpr int64_t TOWRITE = 1000;

  // Every sendmsg() of a pass but the last.
  CHECK(plain_msg_more(true, false, 0, 400, TOWRITE));
  CHECK(plain_msg_more(true, false, 400, 599, TOWRITE));
  CHECK_FALSE(plain_msg_more(true, false, 400, 600, TOWRITE));
  CHECK_FALSE(plain_msg_more(true, false, 0, TOWRITE, TOWRITE));
  // Under write intent the last too.
  CHECK(plain_msg_more(true, true, 400, 600, TOWRITE));
  CHECK(plain_msg_more(true, true, 0, TOWRITE, TOWRITE));
  // Never without corking.
  for (bool more : {false, true}) {
    CHECK_FALSE(plain_msg_more(false, more, 0, 400, TOWRITE));
    CHECK_FALSE(plain_msg_more(false, more, 0, TOWRITE, TOWRITE));
  }
}

TEST_CASE("cork mode", "[write_more]")
{
  SECTION("A TCP connection corks iff proxy.config.net.write_msg_more was set when it started")
  {
    auto *vc = new UnixNetVConnection();
    set_family(vc, AF_INET);
    Access::latch(vc);
    CHECK_FALSE(Access::corks(vc));
    {
      NetWriteMsgMore on(true);
      Access::latch(vc);
      CHECK(Access::corks(vc));
      set_family(vc, AF_INET6);
      Access::latch(vc);
      CHECK(Access::corks(vc));
    }
    // A later change reaches only connections that start after it.
    CHECK(Access::corks(vc));
    vc->clear();
    CHECK_FALSE(Access::corks(vc));
    delete vc;
  }
  SECTION("A Unix domain socket never corks")
  {
    NetWriteMsgMore on(true);
    auto           *vc = new UnixNetVConnection();
    set_family(vc, AF_UNIX);
    Access::latch(vc);
    CHECK_FALSE(Access::corks(vc));
    delete vc;
  }
  SECTION("A TLS connection corks iff it has the corking BIO; a blind tunnel as a TCP connection")
  {
    auto *vc                   = new SSLNetVConnection();
    Access::plain_msg_more(vc) = true;
    CHECK_FALSE(Access::corks(vc));
    Access::tcp_more_enabled(vc) = true;
    Access::plain_msg_more(vc)   = false;
    CHECK(Access::corks(vc));

    vc->attributes = HttpProxyPort::TRANSPORT_BLIND_TUNNEL;
    CHECK_FALSE(Access::corks(vc));
    Access::plain_msg_more(vc) = true;
    CHECK(Access::corks(vc));
    Access::tcp_more_enabled(vc) = false;
    CHECK(Access::corks(vc));
    vc->clear();
    CHECK_FALSE(Access::corks(vc));
    delete vc;
  }
}

TEST_CASE("kTLS cork mode", "[write_more][ktls]")
{
  auto *vc = new SSLNetVConnection();
  // Before the switch the corking BIO decides.
  Access::tcp_more_enabled(vc) = true;
  CHECK(Access::corks(vc));
  // After it, proxy.config.ssl.ktls.cork as latched at the switch.
  Access::ktls_state(vc).state = ktls::ConnState::State::TX;
  Access::tcp_more_enabled(vc) = false;
  CHECK_FALSE(Access::corks(vc));
  CHECK_FALSE(Access::corks_ktls(vc));
  Access::ktls_cork(vc) = true;
  CHECK(Access::corks_ktls(vc));
  // Plaintext MSG_MORE never applies to a kTLS connection.
  Access::plain_msg_more(vc) = true;
  CHECK(Access::corks_ktls(vc));
  Access::ktls_cork(vc) = false;
  CHECK_FALSE(Access::corks(vc));
  // A recycled VC starts uncorked.
  Access::ktls_state(vc)      = {};
  Access::ktls_cork(vc)       = true;
  Access::ktls_open(vc)       = 100;
  Access::ktls_cmsg_flush(vc) = true;
  vc->clear();
  CHECK_FALSE(Access::ktls_cork(vc));
  CHECK(Access::ktls_open(vc) == 0);
  CHECK_FALSE(Access::ktls_cmsg_flush(vc));
  delete vc;
}

TEST_CASE("transports that send iovecs directly", "[write_more][ktls]")
{
  auto *plain = new UnixNetVConnection();
  CHECK(plain->sends_iovecs_directly());
  delete plain;

  auto *vc = new SSLNetVConnection();
  CHECK_FALSE(vc->sends_iovecs_directly());
  Access::ktls_state(vc).state = ktls::ConnState::State::PENDING_FLUSH;
  CHECK_FALSE(vc->sends_iovecs_directly());
  Access::ktls_state(vc).state = ktls::ConnState::State::TX;
  CHECK(vc->sends_iovecs_directly());
  Access::ktls_state(vc) = {};
  delete vc;
}

TEST_CASE("write intent push", "[write_more]")
{
  auto *vc                   = new UnixNetVConnection();
  Access::plain_msg_more(vc) = true;

  SECTION("More to come holds the tail")
  {
    Access::corked_tail(vc) = true;
    vc->set_write_more(true);
    CHECK(Access::corked_tail(vc));
  }
  SECTION("A push with nothing queued pushes the tail")
  {
    Access::corked_tail(vc) = true;
    vc->set_write_more(false);
    CHECK_FALSE(Access::corked_tail(vc));
  }
  SECTION("A push with data queued leaves the tail to the next pass")
  {
    MIOBuffer      *buf    = new_MIOBuffer(BUFFER_SIZE_INDEX_4K);
    IOBufferReader *reader = buf->alloc_reader();
    buf->write("x", 1);
    vc->write.vio.set_reader(reader);
    Access::corked_tail(vc) = true;
    vc->set_write_more(false);
    CHECK(Access::corked_tail(vc));
    vc->write.vio.buffer.clear();
    free_MIOBuffer(buf);
  }
  SECTION("Without corking there is no tail to push")
  {
    Access::plain_msg_more(vc) = false;
    Access::corked_tail(vc)    = true;
    vc->set_write_more(false);
    CHECK(Access::corked_tail(vc));
  }
  delete vc;
}

#if defined(__linux__)
TEST_CASE("set_write_more(false) pushes a held tail on the socket", "[write_more][push_corked_tail]")
{
  constexpr int LEN = 100;
  LoopbackPair  pair;
  char          buf[LEN]     = {};
  auto         *vc           = new UnixNetVConnection();
  vc->con.sock               = UnixSocket{pair.client};
  Access::plain_msg_more(vc) = true;

  REQUIRE(send(pair.client, buf, sizeof(buf), MSG_MORE) == LEN);
  Access::corked_tail(vc) = true;
  vc->set_write_more(true);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  CHECK(unsent_bytes(pair.client) == LEN);

  vc->set_write_more(false);
  REQUIRE(readable_within(pair.server, 100));
  CHECK(recv(pair.server, buf, sizeof(buf), 0) == LEN);

  // The pair owns the socket.
  vc->con.sock = UnixSocket{NO_FD};
  delete vc;
}
#endif

#if TS_HAS_ATS_KTLS
#include "ZeroKeyTLS.h"
#include "../P_SSLConfig.h"
#include "iocore/net/Net.h"

namespace
{
// An SSL VC with kTLS TX on a zero-key socket, MSG_MORE planning on; the pair owns the socket.
struct KTLSWriter {
  LoopbackPair                     pair;
  SSLNetVConnection               *vc     = new SSLNetVConnection();
  MIOBuffer                       *buf    = new_MIOBuffer(BUFFER_SIZE_INDEX_32K);
  IOBufferReader                  *reader = buf->alloc_reader();
  ktls::Stats                      saved  = ktls::stats;
  ts::Metrics::Counter::AtomicType record_flush, cork_tail_push;

  bool
  start(bool cmsg_flush)
  {
    ink_net_init(NET_SYSTEM_MODULE_PUBLIC_VERSION);
    ktls::stats.record_flush   = &record_flush;
    ktls::stats.cork_tail_push = &cork_tail_push;
    if (!zero_key::enable_tx(pair.client)) {
      return false;
    }
    vc->con.sock                 = UnixSocket{pair.client};
    Access::ktls_state(vc).state = ktls::ConnState::State::TX;
    Access::ktls_cork(vc)        = true;
    Access::ktls_cmsg_flush(vc)  = cmsg_flush;
    vc->write.vio.set_reader(reader);
    return true;
  }

  // One write pass of @a len bytes; returns what it wrote.
  int64_t
  pass(int64_t len, bool write_more)
  {
    std::string body(len, 'k');
    buf->write(body.data(), body.size());
    vc->set_write_more(write_more);
    int64_t total = 0;
    int     needs = 0;
    vc->UnixNetVConnection::load_buffer_and_write(len, vc->write.vio.buffer, total, needs);
    return total;
  }

  // The plaintext sizes of the records the peer has, in order.
  std::vector<size_t>
  records(std::vector<uint8_t> &wire)
  {
    zero_key::read_into(pair.server, wire, 50);
    std::vector<size_t> sizes;
    for (const auto &r : zero_key::open_records(wire)) {
      REQUIRE(r.has_value());
      CHECK(r->type == SSL3_RT_APPLICATION_DATA);
      sizes.push_back(r->plain.size());
    }
    return sizes;
  }

  ~KTLSWriter()
  {
    vc->con.sock           = UnixSocket{NO_FD};
    Access::ktls_state(vc) = {};
    vc->write.vio.buffer.clear();
    free_MIOBuffer(buf);
    delete vc;
    ktls::stats = saved;
  }
};
} // namespace

TEST_CASE("kTLS write passes end records where MSG_MORE says", "[write_more][ktls]")
{
  constexpr size_t          R    = ktls::MAX_RECORD_PAYLOAD;
  constexpr int64_t         LEN  = 5 * R + 100;
  constexpr size_t          TAIL = LEN % R;
  const std::vector<size_t> whole{R, R, R, R, R, TAIL};

  SECTION("a push pass closes its last record")
  {
    KTLSWriter w;
    if (!w.start(true)) {
      SKIP("no kernel TLS ULP; load the tls module");
    }
    REQUIRE(w.pass(LEN, false) == LEN);
    CHECK(Access::ktls_open(w.vc) == 0);
    CHECK_FALSE(Access::corked_tail(w.vc));
    std::vector<uint8_t> wire;
    CHECK(w.records(wire) == whole);
  }
  SECTION("under write intent the last record stays open until the push")
  {
    KTLSWriter w;
    if (!w.start(true)) {
      SKIP("no kernel TLS ULP; load the tls module");
    }
    REQUIRE(w.pass(LEN, true) == LEN);
    CHECK(Access::ktls_open(w.vc) == TAIL);
    CHECK(Access::corked_tail(w.vc));
    std::vector<uint8_t> wire;
    CHECK(w.records(wire) == std::vector<size_t>(5, R));
    // Nothing queued: the push closes the open record with a zero-length cmsg.
    w.vc->set_write_more(false);
    CHECK(Access::ktls_open(w.vc) == 0);
    CHECK(w.record_flush.load() == 1);
    CHECK(w.cork_tail_push.load() == 1);
    CHECK(w.records(wire) == whole);
  }
  SECTION("without cmsg flush no pass leaves a record open")
  {
    KTLSWriter w;
    if (!w.start(false)) {
      SKIP("no kernel TLS ULP; load the tls module");
    }
    REQUIRE(w.pass(LEN, true) == LEN);
    CHECK(Access::ktls_open(w.vc) == 0);
    CHECK_FALSE(Access::corked_tail(w.vc));
    std::vector<uint8_t> wire;
    CHECK(w.records(wire) == whole);
    w.vc->set_write_more(false);
    CHECK(w.record_flush.load() == 0);
  }
  SECTION("a close pushes the open record, even without holding the socket")
  {
    KTLSWriter w;
    if (!w.start(true)) {
      SKIP("no kernel TLS ULP; load the tls module");
    }
    REQUIRE(w.pass(LEN, true) == LEN);
    std::vector<uint8_t> wire;
    CHECK(w.records(wire) == std::vector<size_t>(5, R));
    const int       timeout = SSLConfigParams::ktls_close_drain_timeout.exchange(0);
    ktls::ConnState st;
    const bool      held = ktls::drain_and_close(w.pair.client, st, {}, Access::corked_tail(w.vc), Access::ktls_cmsg_flush(w.vc));
    SSLConfigParams::ktls_close_drain_timeout.store(timeout);
    CHECK_FALSE(held);
    CHECK(w.record_flush.load() == 1);
    CHECK(w.records(wire) == whole);
  }
}
#endif
