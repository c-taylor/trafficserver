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
#include <cerrno>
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
  SECTION("A TLS connection corks iff it has the corking BIO; A blind tunnel as a TCP connection")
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
TEST_CASE("push_corked_tail sends a MSG_MORE tail", "[write_more][push_corked_tail]")
{
  constexpr int LEN = 100;
  for (bool nodelay : {true, false}) {
    DYNAMIC_SECTION((nodelay ? "no-delay" : "Nagle") << " socket")
    {
      LoopbackPair pair;
      int          value = nodelay;
      REQUIRE(setsockopt(pair.client, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)) == 0);
      char buf[LEN] = {};

      // MSG_MORE with nothing in flight holds a partial segment.
      REQUIRE(send(pair.client, buf, sizeof(buf), MSG_MORE) == LEN);
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      CHECK(unsent_bytes(pair.client) == LEN);
      CHECK_FALSE(readable_within(pair.server, 0));

      // Clearing TCP_CORK pushes it and leaves TCP_NODELAY as it was.
      REQUIRE(push_corked_tail(pair.client) == 0);
      REQUIRE(readable_within(pair.server, 20));
      CHECK(recv(pair.server, buf, sizeof(buf), 0) == LEN);
      CHECK(unsent_bytes(pair.client) == 0);
      int       after = -1;
      socklen_t len   = sizeof(after);
      REQUIRE(getsockopt(pair.client, IPPROTO_TCP, TCP_NODELAY, &after, &len) == 0);
      CHECK((after != 0) == nodelay);
    }
  }
  // A bad fd reports its errno.
  CHECK(push_corked_tail(-1) == -EBADF);
}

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
  REQUIRE(readable_within(pair.server, 20));
  CHECK(recv(pair.server, buf, sizeof(buf), 0) == LEN);

  // The pair owns the socket.
  vc->con.sock = UnixSocket{NO_FD};
  delete vc;
}
#endif
