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
#include "Send.h"

#include "tscore/Diags.h"
#include "tscore/ink_platform.h"

#include <atomic>
#include <cerrno>
#include <cstring>

#if TS_HAS_ATS_KTLS
#include <linux/sockios.h>
#include <linux/tls.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <mutex>
#include <utility>

static_assert(sizeof(ktls::CryptoInfoAesGcm128) == sizeof(tls12_crypto_info_aes_gcm_128));
static_assert(sizeof(ktls::CryptoInfoAesGcm256) == sizeof(tls12_crypto_info_aes_gcm_256));
static_assert(sizeof(ktls::CryptoInfoChacha20Poly1305) == sizeof(tls12_crypto_info_chacha20_poly1305));
static_assert(ktls::TLS_1_3_VERSION_NUMBER == TLS_1_3_VERSION && ktls::CIPHER_AES_GCM_128 == TLS_CIPHER_AES_GCM_128 &&
              ktls::CIPHER_AES_GCM_256 == TLS_CIPHER_AES_GCM_256 && ktls::CIPHER_CHACHA20_POLY1305 == TLS_CIPHER_CHACHA20_POLY1305);
#endif

using ts::Metrics;

namespace ktls
{
Stats stats;

namespace
{
  // The last probe's Caps, one bit each, so readers never see a probe half stored.
  std::atomic<uint8_t> g_caps{0};
  // Whether TCP_ULP still works: a runtime ENOENT clears it until restart.
  std::atomic<bool> g_ulp_ok{true};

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
  DbgCtl dbg_ctl_ktls{"ssl.ktls"};

  // Whether a probe has run.
  std::atomic<bool> g_probed{false};

  // Store the last probe's capabilities in the cap gauges, once registered and probed.
  void
  publish_caps()
  {
    if (stats.cap_probed == nullptr || !g_probed.load(std::memory_order_acquire)) {
      return;
    }
    const Caps c = caps();
    Metrics::Gauge::store(stats.cap_ulp, c.ulp);
    Metrics::Gauge::store(stats.cap_tx13_aes128, c.tx13_aes128);
    Metrics::Gauge::store(stats.cap_tx13_aes256, c.tx13_aes256);
    Metrics::Gauge::store(stats.cap_tx13_chacha, c.tx13_chacha);
    Metrics::Gauge::store(stats.cap_tx_rekey, c.tx_rekey);
    Metrics::Gauge::store(stats.cap_tx_max_payload, c.tx_max_payload);
    Metrics::Gauge::store(stats.cap_cmsg_flush, c.cmsg_flush);
    Metrics::Gauge::store(stats.cap_probed, 1);
  }

  // Under g_probe_mutex: whether the last startup() wanted kTLS, and whether "not probed" was logged.
  std::mutex            g_probe_mutex;
  bool                  g_wanted       = false;
  bool                  g_noted_unused = false;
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
  constexpr size_t ONE_BYTE_RECORD     = 5 + 1 + 1 + 16;
  constexpr int    PROBE_SOCKET_MS     = 100;
  constexpr int    PROBE_NEGATIVE_MS   = 20;
  constexpr int    PROBE_FLUSH_WAIT_MS = 100;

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

uint8_t
parse_ciphers(std::string_view list, std::vector<std::string_view> *unknown)
{
  constexpr std::string_view blank = " \t";
  uint8_t                    set   = 0;
  while (!list.empty()) {
    const size_t     sep  = list.find_first_of(":,");
    std::string_view name = list.substr(0, sep);
    list                  = sep == std::string_view::npos ? std::string_view{} : list.substr(sep + 1);
    name.remove_prefix(std::min(name.find_first_not_of(blank), name.size()));
    name.remove_suffix(name.size() - (name.find_last_not_of(blank) + 1));
    if (name == "TLS_AES_128_GCM_SHA256") {
      set |= cipher_bit(Cipher::AES_128_GCM);
    } else if (name == "TLS_AES_256_GCM_SHA384") {
      set |= cipher_bit(Cipher::AES_256_GCM);
    } else if (name == "TLS_CHACHA20_POLY1305_SHA256") {
      set |= cipher_bit(Cipher::CHACHA20_POLY1305);
    } else if (!name.empty() && unknown != nullptr) {
      unknown->push_back(name);
    }
  }
  return set;
}

Fallback
check_eligibility(const Eligibility &e, const Caps &c)
{
  if (!c.ulp) {
    return Fallback::ULP_UNAVAILABLE;
  }
  if (!e.inbound || e.tunnel) {
    return Fallback::TUNNEL;
  }
  if (e.version != TLS_1_3_VERSION_NUMBER) {
    return Fallback::VERSION;
  }
  if (e.in_init || e.early_data) {
    return Fallback::EARLY_DATA;
  }
  if (e.cipher == Cipher::NONE || !(e.allowed & cipher_bit(e.cipher)) || !c.supports(e.cipher)) {
    return Fallback::CIPHER;
  }
  if (e.max_record != 0) {
    return Fallback::RECORD_SIZE;
  }
  if (e.redo_write != 0) {
    return Fallback::PENDING_WRITE;
  }
  return Fallback::NONE;
}

Fallback
classify_ulp_errno(int err)
{
  switch (err) {
  case ENOENT:
  case ENOPROTOOPT:
    return Fallback::ULP_UNAVAILABLE;
  case ENOTCONN:
    return Fallback::NOT_CONNECTED;
  default:
    return Fallback::ULP_ERROR;
  }
}

void
count_fallback(Fallback f)
{
  Metrics::Counter::AtomicType *m = nullptr;
  switch (f) {
  case Fallback::VERSION:
    m = stats.fallback_version;
    break;
  case Fallback::CIPHER:
    m = stats.fallback_cipher;
    break;
  case Fallback::EARLY_DATA:
    m = stats.fallback_early_data;
    break;
  case Fallback::RECORD_SIZE:
    m = stats.fallback_record_size;
    break;
  case Fallback::TUNNEL:
    m = stats.fallback_tunnel;
    break;
  case Fallback::ULP_UNAVAILABLE:
    m = stats.fallback_ulp_unavailable;
    break;
  case Fallback::NOT_CONNECTED:
    m = stats.fallback_not_connected;
    break;
  case Fallback::ULP_ERROR:
    m = stats.fallback_ulp_error;
    break;
  case Fallback::TX_ERROR:
    m = stats.fallback_tx_error;
    break;
  case Fallback::FLUSH:
    m = stats.fallback_flush;
    break;
  case Fallback::NONE:
  case Fallback::PENDING_WRITE:
    break;
  }
  if (m != nullptr) {
    Metrics::Counter::increment(m);
  }
}

#if TS_HAS_ATS_KTLS
int
enable_ulp(int fd)
{
  return set_ulp(fd);
}

bool
write_ready(int fd)
{
  pollfd p{fd, POLLOUT, 0};
  return ::poll(&p, 1, 0) > 0;
}

int
set_tx(int fd, const CryptoInfo &ci, size_t ci_len)
{
  return ::setsockopt(fd, SOL_TLS, TLS_TX, &ci, ci_len) == 0 ? 0 : errno;
}

int
flush_record(int fd)
{
  return send_with_type(fd, RECORD_TYPE_APPLICATION_DATA, nullptr, 0, MSG_DONTWAIT | MSG_NOSIGNAL) >= 0 ? 0 : errno;
}

void
push_open_record(int fd, bool cmsg_flush)
{
  if (cmsg_flush) {
    // EAGAIN still closes the record: it is queued behind TCP.
    if (int err = flush_record(fd); err == 0 || err == EAGAIN || err == EWOULDBLOCK) {
      Metrics::Counter::increment(stats.record_flush);
    }
  }
  Metrics::Counter::increment(stats.cork_tail_push);
}

Control
send_control(int fd, uint8_t type, std::span<const uint8_t> body)
{
  // A full TCP fails the open record's push with EAGAIN, yet closes the record; a second flush then has nothing to push.
  int err = flush_record(fd);
  if (err != 0) {
    err = flush_record(fd);
  }
  if (err == EAGAIN || err == EWOULDBLOCK) {
    return Control::WOULD_BLOCK;
  }
  // Any other flush error: a kernel without cmsg flush never leaves a record open, so the alert still gets its own record.
  const ssize_t r = send_with_type(fd, type, body.data(), body.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
  if (r == static_cast<ssize_t>(body.size())) {
    return Control::OK;
  }
  return r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) ? Control::WOULD_BLOCK : Control::ERROR;
}

Control
send_close_notify_record(int fd)
{
  return send_control(fd, RECORD_TYPE_ALERT, CLOSE_NOTIFY_ALERT);
}

int
unsent_bytes(int fd)
{
  int unsent = 0;
  return ::ioctl(fd, SIOCOUTQNSD, &unsent) == 0 ? unsent : -errno;
}

int
queued_bytes(int fd)
{
  int queued = 0;
  return ::ioctl(fd, SIOCOUTQ, &queued) == 0 ? queued : -errno;
}

// TCP_CLOSE from <netinet/tcp.h>, which clashes with the <linux/tcp.h> that ink_platform.h includes.
constexpr uint8_t TCP_STATE_CLOSE = 7;

bool
tcp_closed(int fd)
{
  tcp_info  info{};
  socklen_t len = sizeof(info);
  return ::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) == 0 && info.tcpi_state == TCP_STATE_CLOSE;
}
#endif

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
  Caps c = caps_from_bits(g_caps.load(std::memory_order_acquire));
  c.ulp  = c.ulp && g_ulp_ok.load(std::memory_order_relaxed);
  return c;
}

void
disable_ulp()
{
  g_ulp_ok.store(false, std::memory_order_relaxed);
  if (stats.cap_ulp != nullptr) {
    Metrics::Gauge::store(stats.cap_ulp, 0);
  }
}

void
register_stats()
{
#if TS_HAS_ATS_KTLS
  using C = Metrics::Counter;
  using G = Metrics::Gauge;
  // clang-format off
  stats.tx_switched                 = C::createPtr("proxy.process.ssl.ktls.tx_switched");
  stats.tx_switched_aes128          = C::createPtr("proxy.process.ssl.ktls.tx_switched_aes128");
  stats.tx_switched_aes256          = C::createPtr("proxy.process.ssl.ktls.tx_switched_aes256");
  stats.tx_switched_chacha          = C::createPtr("proxy.process.ssl.ktls.tx_switched_chacha");
  stats.tx_active                   = G::createPtr("proxy.process.ssl.ktls.tx_active");
  stats.fallback_version            = C::createPtr("proxy.process.ssl.ktls.fallback_version");
  stats.fallback_cipher             = C::createPtr("proxy.process.ssl.ktls.fallback_cipher");
  stats.fallback_early_data         = C::createPtr("proxy.process.ssl.ktls.fallback_early_data");
  stats.fallback_record_size        = C::createPtr("proxy.process.ssl.ktls.fallback_record_size");
  stats.fallback_tunnel             = C::createPtr("proxy.process.ssl.ktls.fallback_tunnel");
  stats.fallback_ulp_unavailable    = C::createPtr("proxy.process.ssl.ktls.fallback_ulp_unavailable");
  stats.fallback_not_connected      = C::createPtr("proxy.process.ssl.ktls.fallback_not_connected");
  stats.fallback_ulp_error          = C::createPtr("proxy.process.ssl.ktls.fallback_ulp_error");
  stats.fallback_tx_error           = C::createPtr("proxy.process.ssl.ktls.fallback_tx_error");
  stats.fallback_flush              = C::createPtr("proxy.process.ssl.ktls.fallback_flush");
  stats.switch_deferred             = C::createPtr("proxy.process.ssl.ktls.switch_deferred");
  stats.sni_disabled                = C::createPtr("proxy.process.ssl.ktls.sni_disabled");
  stats.peer_key_update             = C::createPtr("proxy.process.ssl.ktls.peer_key_update");
  stats.peer_key_update_requested   = C::createPtr("proxy.process.ssl.ktls.peer_key_update_requested");
  stats.close_unexpected_bssl_write = C::createPtr("proxy.process.ssl.ktls.close_unexpected_bssl_write");
  stats.close_forced                = C::createPtr("proxy.process.ssl.ktls.close_forced");
  stats.close_notify_sent           = C::createPtr("proxy.process.ssl.ktls.close_notify_sent");
  stats.close_notify_eagain         = C::createPtr("proxy.process.ssl.ktls.close_notify_eagain");
  stats.close_with_queue            = C::createPtr("proxy.process.ssl.ktls.close_with_queue");
  stats.record_flush                = C::createPtr("proxy.process.ssl.ktls.record_flush");
  stats.cork_tail_push              = C::createPtr("proxy.process.ssl.ktls.cork_tail_push");
  stats.close_drain_deferred        = C::createPtr("proxy.process.ssl.ktls.close_drain_deferred");
  stats.close_drain_timeout_unsent  = C::createPtr("proxy.process.ssl.ktls.close_drain_timeout_unsent");
  stats.close_drain_timeout_unacked = C::createPtr("proxy.process.ssl.ktls.close_drain_timeout_unacked");
  stats.close_drain_overflow        = C::createPtr("proxy.process.ssl.ktls.close_drain_overflow");
  stats.close_drain_held            = G::createPtr("proxy.process.ssl.ktls.close_drain_held");
  stats.cap_ulp                     = G::createPtr("proxy.process.ssl.ktls.cap.ulp");
  stats.cap_tx13_aes128             = G::createPtr("proxy.process.ssl.ktls.cap.tx13_aes128");
  stats.cap_tx13_aes256             = G::createPtr("proxy.process.ssl.ktls.cap.tx13_aes256");
  stats.cap_tx13_chacha             = G::createPtr("proxy.process.ssl.ktls.cap.tx13_chacha");
  stats.cap_tx_rekey                = G::createPtr("proxy.process.ssl.ktls.cap.tx_rekey");
  stats.cap_tx_max_payload          = G::createPtr("proxy.process.ssl.ktls.cap.tx_max_payload");
  stats.cap_cmsg_flush              = G::createPtr("proxy.process.ssl.ktls.cap.cmsg_flush");
  stats.cap_probed                  = G::createPtr("proxy.process.ssl.ktls.cap.probed");
  // clang-format on
  publish_caps();
#endif
}

void
startup(bool wanted)
{
#if TS_HAS_ATS_KTLS
  std::lock_guard<std::mutex> lock(g_probe_mutex);
  if (!wanted && !g_noted_unused && !g_probed.load(std::memory_order_relaxed)) {
    Dbg(dbg_ctl_ktls, "kernel not probed while kTLS is off");
    g_noted_unused = true;
  }
  if (std::exchange(g_wanted, wanted) || !wanted) {
    return;
  }
  Caps c;
  probe(c);
  g_caps.store(caps_to_bits(c), std::memory_order_release);
  g_probed.store(true, std::memory_order_release);
  g_probe_count.fetch_add(1, std::memory_order_relaxed);
  // A runtime ENOENT from TCP_ULP (disable_ulp()) holds until restart, whatever this probe found.
  c = caps();
  Note("kTLS TX:%s%s%s; ulp=%s; rekey=%s; max_payload=%s; cmsg_flush=%s", c.tx13_aes128 ? " aes128" : "",
       c.tx13_aes256 ? " aes256" : "", c.tx13_chacha ? " chacha" : "", c.ulp ? "yes" : "no", c.tx_rekey ? "yes" : "no",
       c.tx_max_payload ? "yes" : "no", c.cmsg_flush ? "yes" : "no");
  publish_caps();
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
