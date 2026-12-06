/** @file

  ATS-managed kTLS: the kernel layer, which knows no TLS library.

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

#include "Kernel.h"

#include "tscore/Diags.h"
#include "tscore/ink_platform.h"

#include <atomic>
#include <cstring>

#if TS_HAS_ATS_KTLS
#include <linux/tls.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <mutex>
#include <utility>

static_assert(sizeof(ktls::CryptoInfoAesGcm128) == sizeof(tls12_crypto_info_aes_gcm_128));
static_assert(sizeof(ktls::CryptoInfoAesGcm256) == sizeof(tls12_crypto_info_aes_gcm_256));
static_assert(sizeof(ktls::CryptoInfoChacha20Poly1305) == sizeof(tls12_crypto_info_chacha20_poly1305));
static_assert(ktls::TLS_1_3_VERSION_NUMBER == TLS_1_3_VERSION && ktls::CIPHER_AES_GCM_128 == TLS_CIPHER_AES_GCM_128 &&
              ktls::CIPHER_AES_GCM_256 == TLS_CIPHER_AES_GCM_256 && ktls::CIPHER_CHACHA20_POLY1305 == TLS_CIPHER_CHACHA20_POLY1305);
#endif

namespace ktls
{
namespace
{
  // The last probe's Caps, one bit each, so readers never see a probe half stored.
  std::atomic<uint8_t> g_caps{0};

  constexpr Caps
  caps_from_bits(uint8_t b)
  {
    Caps c;
    c.ulp            = b & 1;
    c.tx13_aes128    = b & (1 << 1);
    c.tx13_aes256    = b & (1 << 2);
    c.tx13_chacha    = b & (1 << 3);
    c.tx_rekey       = b & (1 << 4);
    c.tx_max_payload = b & (1 << 5);
    c.cmsg_flush     = b & (1 << 6);
    return c;
  }

#if TS_HAS_ATS_KTLS
  // Under g_probe_mutex: whether the last startup() wanted kTLS.
  std::mutex            g_probe_mutex;
  bool                  g_wanted = false;
  std::atomic<unsigned> g_probe_count{0};

  constexpr uint8_t
  caps_to_bits(const Caps &c)
  {
    return static_cast<uint8_t>(c.ulp | (c.tx13_aes128 << 1) | (c.tx13_aes256 << 2) | (c.tx13_chacha << 3) | (c.tx_rekey << 4) |
                                (c.tx_max_payload << 5) | (c.cmsg_flush << 6));
  }

#ifndef TCP_ULP
#define TCP_ULP 31
#endif
#ifndef SOL_TLS
#define SOL_TLS 282
#endif
#ifndef TLS_TX_MAX_PAYLOAD_LEN
#define TLS_TX_MAX_PAYLOAD_LEN 5
#endif

  constexpr uint8_t RECORD_TYPE_APPLICATION_DATA = 23;
  // A TLS 1.3 record of one payload byte: header, payload, inner content type, AEAD tag.
  constexpr size_t   ONE_BYTE_RECORD     = 5 + 1 + 1 + 16;
  constexpr uint16_t MAX_RECORD_PAYLOAD  = 16384;
  constexpr int      PROBE_SOCKET_MS     = 100;
  constexpr int      PROBE_NEGATIVE_MS   = 20;
  constexpr int      PROBE_FLUSH_WAIT_MS = 100;

  // A connected loopback TCP pair, IPv4 or else IPv6, closed on destruction.
  struct LoopbackPair {
    int a = -1;
    int b = -1;

    LoopbackPair() = default;
    ~LoopbackPair() { reset(); }
    LoopbackPair(const LoopbackPair &)            = delete;
    LoopbackPair &operator=(const LoopbackPair &) = delete;

    void
    reset()
    {
      for (int *fd : {&a, &b}) {
        if (*fd >= 0) {
          ::close(*fd);
          *fd = -1;
        }
      }
    }

    // Returns 0 or the last errno.
    int
    open()
    {
      int err = open(AF_INET);
      return err == 0 ? 0 : open(AF_INET6);
    }

    int
    open(int family)
    {
      reset();
      sockaddr_storage addr{};
      socklen_t        len;
      if (family == AF_INET) {
        auto *in            = reinterpret_cast<sockaddr_in *>(&addr);
        in->sin_family      = AF_INET;
        in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len                 = sizeof(*in);
      } else {
        auto *in6        = reinterpret_cast<sockaddr_in6 *>(&addr);
        in6->sin6_family = AF_INET6;
        in6->sin6_addr   = in6addr_loopback;
        len              = sizeof(*in6);
      }
      int listener = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
      if (listener < 0) {
        return errno;
      }
      bool ok = ::bind(listener, reinterpret_cast<sockaddr *>(&addr), len) == 0 && ::listen(listener, 1) == 0 &&
                ::getsockname(listener, reinterpret_cast<sockaddr *>(&addr), &len) == 0;
      if (ok) {
        a  = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        ok = a >= 0 && ::connect(a, reinterpret_cast<sockaddr *>(&addr), len) == 0;
      }
      if (ok) {
        b  = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        ok = b >= 0;
      }
      int err = ok ? 0 : errno;
      ::close(listener);
      if (!ok) {
        reset();
        return err != 0 ? err : EIO;
      }
      timeval tv{0, PROBE_SOCKET_MS * 1000};
      ::setsockopt(a, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
      ::setsockopt(b, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      return 0;
    }
  };

  int
  set_ulp(int fd)
  {
    return ::setsockopt(fd, IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")) == 0 ? 0 : errno;
  }

  // TLS_TX with a zero key and IV for @a c; returns 0 or errno.
  int
  set_zero_tx(int fd, Cipher c)
  {
    static constexpr uint8_t zero[32] = {};
    static_assert(IV_LEN <= sizeof(zero));
    CryptoInfo   ci;
    const size_t len = build_crypto_info(c, {zero, key_len(c)}, {zero, IV_LEN}, 0, ci);
    if (len == 0) {
      return EINVAL;
    }
    return ::setsockopt(fd, SOL_TLS, TLS_TX, &ci, len) == 0 ? 0 : errno;
  }

  // A pair with kTLS TX on @a a for @a c; returns 0 or the failing errno.
  int
  tx_pair(LoopbackPair &pair, Cipher c)
  {
    if (int err = pair.open(); err != 0) {
      return err;
    }
    if (int err = set_ulp(pair.a); err != 0) {
      return err;
    }
    return set_zero_tx(pair.a, c);
  }

  // sendmsg() of @a len bytes with a TLS_SET_RECORD_TYPE cmsg.
  ssize_t
  send_with_type(int fd, uint8_t type, const void *buf, size_t len, int flags)
  {
    union {
      cmsghdr align;
      char    buf[CMSG_SPACE(sizeof(type))];
    } cbuf{};
    iovec  iov{const_cast<void *>(buf), len};
    msghdr msg{};
    msg.msg_iov        = len ? &iov : nullptr;
    msg.msg_iovlen     = len ? 1 : 0;
    msg.msg_control    = cbuf.buf;
    msg.msg_controllen = sizeof(cbuf.buf);
    cmsghdr *cmsg      = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level   = SOL_TLS;
    cmsg->cmsg_type    = TLS_SET_RECORD_TYPE;
    cmsg->cmsg_len     = CMSG_LEN(sizeof(type));
    *CMSG_DATA(cmsg)   = type;
    return ::sendmsg(fd, &msg, flags);
  }

  // Bytes readable on @a fd within @a ms milliseconds, up to @a want.
  size_t
  read_within(int fd, size_t want, int ms)
  {
    char   buf[64];
    size_t got = 0;
    while (got < want) {
      pollfd p{fd, POLLIN, 0};
      if (::poll(&p, 1, ms) <= 0) {
        break;
      }
      ssize_t r = ::recv(fd, buf, std::min(sizeof(buf), want - got), MSG_DONTWAIT);
      if (r <= 0) {
        break;
      }
      got += r;
    }
    return got;
  }

  void
  probe(Caps &c)
  {
    {
      LoopbackPair pair;
      if (int err = pair.open(); err != 0) {
        Warning("kTLS TX: loopback probe sockets failed: %s", strerror(err));
        return;
      }
      if (int err = set_ulp(pair.a); err != 0) {
        Warning("kTLS TX unavailable: TCP_ULP \"tls\" failed: %s; load it with modprobe tls or /etc/modules-load.d", strerror(err));
        return;
      }
      c.ulp = true;
    }
    {
      LoopbackPair pair;
      c.tx13_aes128 = tx_pair(pair, Cipher::AES_128_GCM) == 0;
      if (c.tx13_aes128) {
        // A TX re-set is accepted only where the kernel can rekey.
        c.tx_rekey           = set_zero_tx(pair.a, Cipher::AES_128_GCM) == 0;
        uint16_t max_payload = MAX_RECORD_PAYLOAD;
        c.tx_max_payload     = ::setsockopt(pair.a, SOL_TLS, TLS_TX_MAX_PAYLOAD_LEN, &max_payload, sizeof(max_payload)) == 0;
      }
    }
    {
      LoopbackPair pair;
      c.tx13_aes256 = tx_pair(pair, Cipher::AES_256_GCM) == 0;
    }
    {
      LoopbackPair pair;
      c.tx13_chacha = tx_pair(pair, Cipher::CHACHA20_POLY1305) == 0;
    }
    if (c.tx13_aes128) {
      LoopbackPair pair;
      // One byte with MSG_MORE stays in the open record; the zero-length cmsg must emit it as one record.
      if (tx_pair(pair, Cipher::AES_128_GCM) == 0 && ::send(pair.a, "x", 1, MSG_MORE) == 1 &&
          read_within(pair.b, 1, PROBE_NEGATIVE_MS) == 0 &&
          send_with_type(pair.a, RECORD_TYPE_APPLICATION_DATA, nullptr, 0, MSG_DONTWAIT | MSG_NOSIGNAL) >= 0) {
        c.cmsg_flush = read_within(pair.b, ONE_BYTE_RECORD, PROBE_FLUSH_WAIT_MS) == ONE_BYTE_RECORD &&
                       read_within(pair.b, 1, PROBE_NEGATIVE_MS) == 0;
      }
    }
  }
#endif
} // namespace

Cipher
cipher_from_protocol_id(uint16_t id)
{
  switch (id) {
  case SUITE_AES_128_GCM_SHA256:
    return Cipher::AES_128_GCM;
  case SUITE_AES_256_GCM_SHA384:
    return Cipher::AES_256_GCM;
  case SUITE_CHACHA20_POLY1305_SHA256:
    return Cipher::CHACHA20_POLY1305;
  default:
    return Cipher::NONE;
  }
}

size_t
key_len(Cipher c)
{
  switch (c) {
  case Cipher::AES_128_GCM:
    return sizeof(CryptoInfoAesGcm128::key);
  case Cipher::AES_256_GCM:
    return sizeof(CryptoInfoAesGcm256::key);
  case Cipher::CHACHA20_POLY1305:
    return sizeof(CryptoInfoChacha20Poly1305::key);
  default:
    return 0;
  }
}

size_t
build_crypto_info(Cipher c, std::span<const uint8_t> key, std::span<const uint8_t> iv, uint64_t seq, CryptoInfo &out)
{
  std::memset(&out, 0, sizeof(out));
  if (key.size() != key_len(c) || key.empty() || iv.size() != IV_LEN) {
    return 0;
  }
  uint8_t rec_seq[8];
  for (int i = 7; i >= 0; --i, seq >>= 8) {
    rec_seq[i] = static_cast<uint8_t>(seq);
  }
  out.info.version = TLS_1_3_VERSION_NUMBER;
  // GCM: the first 4 IV bytes are the salt, the rest the IV; ChaCha20 takes all 12 as IV.
  switch (c) {
  case Cipher::AES_128_GCM:
    out.info.cipher_type = CIPHER_AES_GCM_128;
    std::memcpy(out.aes128.salt, iv.data(), sizeof(out.aes128.salt));
    std::memcpy(out.aes128.iv, iv.data() + sizeof(out.aes128.salt), sizeof(out.aes128.iv));
    std::memcpy(out.aes128.key, key.data(), key.size());
    std::memcpy(out.aes128.rec_seq, rec_seq, sizeof(rec_seq));
    return sizeof(out.aes128);
  case Cipher::AES_256_GCM:
    out.info.cipher_type = CIPHER_AES_GCM_256;
    std::memcpy(out.aes256.salt, iv.data(), sizeof(out.aes256.salt));
    std::memcpy(out.aes256.iv, iv.data() + sizeof(out.aes256.salt), sizeof(out.aes256.iv));
    std::memcpy(out.aes256.key, key.data(), key.size());
    std::memcpy(out.aes256.rec_seq, rec_seq, sizeof(rec_seq));
    return sizeof(out.aes256);
  case Cipher::CHACHA20_POLY1305:
    out.info.cipher_type = CIPHER_CHACHA20_POLY1305;
    std::memcpy(out.chacha.iv, iv.data(), sizeof(out.chacha.iv));
    std::memcpy(out.chacha.key, key.data(), key.size());
    std::memcpy(out.chacha.rec_seq, rec_seq, sizeof(rec_seq));
    return sizeof(out.chacha);
  default:
    return 0;
  }
}

bool
Caps::supports(Cipher c) const
{
  switch (c) {
  case Cipher::AES_128_GCM:
    return tx13_aes128;
  case Cipher::AES_256_GCM:
    return tx13_aes256;
  case Cipher::CHACHA20_POLY1305:
    return tx13_chacha;
  default:
    return false;
  }
}

Caps
caps()
{
  return caps_from_bits(g_caps.load(std::memory_order_acquire));
}

void
startup(bool wanted)
{
#if TS_HAS_ATS_KTLS
  std::lock_guard<std::mutex> lock(g_probe_mutex);
  if (std::exchange(g_wanted, wanted) || !wanted) {
    return;
  }
  Caps c;
  probe(c);
  g_caps.store(caps_to_bits(c), std::memory_order_release);
  g_probe_count.fetch_add(1, std::memory_order_relaxed);
  Note("kTLS TX:%s%s%s; ulp=%s; rekey=%s; max_payload=%s; cmsg_flush=%s", c.tx13_aes128 ? " aes128" : "",
       c.tx13_aes256 ? " aes256" : "", c.tx13_chacha ? " chacha" : "", c.ulp ? "yes" : "no", c.tx_rekey ? "yes" : "no",
       c.tx_max_payload ? "yes" : "no", c.cmsg_flush ? "yes" : "no");
#else
  (void)wanted;
#endif
}

namespace detail
{
  unsigned
  probe_count()
  {
#if TS_HAS_ATS_KTLS
    return g_probe_count.load(std::memory_order_relaxed);
#else
    return 0;
#endif
  }
} // namespace detail
} // namespace ktls
