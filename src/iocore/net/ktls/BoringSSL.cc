/** @file

  ATS-managed kTLS: the BoringSSL layer, built only with BoringSSL's traffic-secret getter.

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

#include "BoringSSL.h"

#if TS_HAS_ATS_KTLS
#include "../P_SSLConfig.h"
#include "tscore/Diags.h"
#endif

#include <openssl/bio.h>
#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>

#include <cinttypes>
#include <cstring>
#include <limits>

using ts::Metrics;

namespace ktls
{
namespace
{
  constexpr std::string_view LABEL_PREFIX = "tls13 ";
  // HkdfLabel.label is opaque<7..255>.
  constexpr size_t MAX_LABEL = 255;

  // Leave @a out holding no key material.
  void
  clear(PreparedTx &out)
  {
    OPENSSL_cleanse(&out.ci, sizeof(out.ci));
    out.ci_len = 0;
    out.cipher = Cipher::NONE;
    out.seq    = 0;
  }

  Prepare
  refuse(PreparedTx &out)
  {
    clear(out);
    ERR_clear_error();
    return Prepare::FAILED;
  }
} // namespace

bool
hkdf_expand_label(const EVP_MD *md, std::span<const uint8_t> secret, std::string_view label, std::span<uint8_t> out)
{
  // HkdfLabel: uint16 length, then label and an empty context, each with a one-byte length.
  uint8_t      info[2 + 1 + MAX_LABEL + 1];
  const size_t full = LABEL_PREFIX.size() + label.size();
  if (out.size() > std::numeric_limits<uint16_t>::max() || full > MAX_LABEL) {
    return false;
  }
  size_t n  = 0;
  info[n++] = static_cast<uint8_t>(out.size() >> 8);
  info[n++] = static_cast<uint8_t>(out.size());
  info[n++] = static_cast<uint8_t>(full);
  std::memcpy(info + n, LABEL_PREFIX.data(), LABEL_PREFIX.size());
  n += LABEL_PREFIX.size();
  std::memcpy(info + n, label.data(), label.size());
  n         += label.size();
  info[n++]  = 0;
  return HKDF_expand(out.data(), out.size(), md, secret.data(), secret.size(), info, n) == 1;
}

bool
derive_key_iv(const EVP_MD *md, std::span<const uint8_t> secret, Cipher c, std::span<uint8_t> key, std::span<uint8_t> iv)
{
  return key.size() == key_len(c) && key.size() != 0 && iv.size() == IV_LEN && hkdf_expand_label(md, secret, "key", key) &&
         hkdf_expand_label(md, secret, "iv", iv);
}

PreparedTx::~PreparedTx()
{
  OPENSSL_cleanse(&ci, sizeof(ci));
}

Prepare
prepare_tx(SSL *ssl, PreparedTx &out)
{
  clear(out);
  // A zero-length SSL_write seals and writes pending records, such as deferred tickets, and returns 0 once they are out. That
  // assumes the BIO reports a short write as -1 with retry, as ATS's socket BIOs do: a BIO write returning 0 also gives 0.
  const int r = SSL_write(ssl, "", 0);
  if (r < 0 && SSL_get_error(ssl, r) == SSL_ERROR_WANT_WRITE) {
    return Prepare::WANT_WRITE;
  }
  if (r != 0 || ERR_peek_error() != 0) {
    return refuse(out);
  }
  const SSL_CIPHER *suite = SSL_get_current_cipher(ssl);
  out.cipher              = suite ? cipher_from_protocol_id(SSL_CIPHER_get_protocol_id(suite)) : Cipher::NONE;
  const EVP_MD *md        = suite ? SSL_CIPHER_get_handshake_digest(suite) : nullptr;
  if (out.cipher == Cipher::NONE || md == nullptr) {
    return refuse(out);
  }
  out.seq = SSL_get_write_sequence(ssl);
  bssl::Span<const uint8_t> rd, wr;
  if (!bssl::SSL_get_traffic_secrets(ssl, &rd, &wr) || wr.size() != EVP_MD_size(md)) {
    return refuse(out);
  }
  uint8_t      key[32], iv[IV_LEN];
  const size_t klen = key_len(out.cipher);
  bool         ok   = klen <= sizeof(key) && derive_key_iv(md, {wr.data(), wr.size()}, out.cipher, {key, klen}, iv);
  if (ok) {
    out.ci_len = build_crypto_info(out.cipher, {key, klen}, iv, out.seq, out.ci);
    ok         = out.ci_len != 0;
  }
  OPENSSL_cleanse(key, sizeof(key));
  OPENSSL_cleanse(iv, sizeof(iv));
  return ok ? Prepare::OK : refuse(out);
}

namespace
{
  int
  sink_write(BIO *bio, const char *, int len)
  {
    *static_cast<uint64_t *>(BIO_get_data(bio)) += len;
    return len;
  }

  int
  sink_read(BIO *, char *, int)
  {
    return -1;
  }

  long
  sink_ctrl(BIO *, int cmd, long, void *)
  {
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
  }

  int
  sink_create(BIO *bio)
  {
    BIO_set_init(bio, 1);
    return 1;
  }

  const BIO_METHOD *
  sink_method()
  {
    static BIO_METHOD *method = [] {
      BIO_METHOD *m = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "ktls_sink");
      BIO_meth_set_write(m, sink_write);
      BIO_meth_set_read(m, sink_read);
      BIO_meth_set_ctrl(m, sink_ctrl);
      BIO_meth_set_create(m, sink_create);
      return m;
    }();
    return method;
  }
} // namespace

BIO *
new_sink_bio(uint64_t *seen)
{
  BIO *bio = BIO_new(sink_method());
  if (bio != nullptr) {
    BIO_set_data(bio, seen);
  }
  return bio;
}

namespace
{
  void
  msg_cb(int write_p, int /* version ATS_UNUSED */, int content_type, const void *buf, size_t len, SSL * /* ssl ATS_UNUSED */,
         void *arg)
  {
    note_message(*static_cast<ConnState *>(arg), write_p, content_type, {static_cast<const uint8_t *>(buf), len});
  }
} // namespace

void
commit_tx(SSL *ssl, BIO *sink, ConnState &st)
{
  SSL_set0_wbio(ssl, sink);
  SSL_set_quiet_shutdown(ssl, 1);
  SSL_set_msg_callback(ssl, &msg_cb);
  SSL_set_msg_callback_arg(ssl, &st);
  st.state = ConnState::State::TX;
}

void
note_message(ConnState &st, int write_p, int content_type, std::span<const uint8_t> msg)
{
  if (content_type != SSL3_RT_HANDSHAKE && content_type != SSL3_RT_ALERT) {
    return;
  }
  if (write_p) {
    // Any post-switch BoringSSL write (KeyUpdate response, alert) means close without sending.
    st.explained = true;
    return;
  }
  // KeyUpdate: a 4-byte handshake header, then request_update (RFC 8446 section 4.6.3).
  if (content_type == SSL3_RT_HANDSHAKE && msg.size() >= 5 && msg[0] == SSL3_MT_KEY_UPDATE) {
    Metrics::Counter::increment(stats.peer_key_update);
    if (msg[4] == SSL_KEY_UPDATE_REQUESTED) {
      Metrics::Counter::increment(stats.peer_key_update_requested);
    }
  }
}

#if TS_HAS_ATS_KTLS
namespace
{
  DbgCtl dbg_ctl_ssl{"ssl"};
} // namespace

Switched
try_enable_tx(SSL *ssl, int fd, const SwitchInput &in, ConnState &st)
{
  // Decided per connection at the handshake's end, sni.yaml first; a deferred switch is dropped once kTLS is disabled.
  const Policy policy = SSLConfigParams::ktls_policy.load(std::memory_order_relaxed);
  if (policy.for_connection(in.sni) != Mode::ATS || ssl == nullptr) {
    if (policy.sni_disabled(in.sni)) {
      Metrics::Counter::increment(stats.sni_disabled);
    }
    st.state = ConnState::State::OFF;
    return {};
  }
  Eligibility e;
  e.inbound    = in.inbound;
  e.tunnel     = in.tunnel;
  e.version    = SSL_version(ssl);
  e.in_init    = SSL_in_init(ssl);
  e.early_data = SSL_early_data_accepted(ssl);
  if (const SSL_CIPHER *suite = SSL_get_current_cipher(ssl); suite != nullptr) {
    e.cipher = cipher_from_protocol_id(SSL_CIPHER_get_protocol_id(suite));
  }
  e.allowed    = SSLConfigParams::ktls_ciphers;
  e.max_record = SSLConfigParams::ssl_maxrecord;
  e.redo_write = in.redo_write;

  auto fallback = [&st](Fallback f) -> Switched {
    count_fallback(f);
    st.state = ConnState::State::OFF;
    Dbg(dbg_ctl_ssl, "kTLS TX fallback %d", static_cast<int>(f));
    return {};
  };
  if (Fallback f = check_eligibility(e, caps()); f != Fallback::NONE) {
    return fallback(f);
  }

  // Allocated before the commit point, so everything after it is infallible.
  BIO *sink = new_sink_bio(&st.sink_seen);
  ink_release_assert(sink != nullptr);

  // Test faults: 3 and 4 fake a blocked flush (always, first attempt only); 1, 5 and 6 fake TCP_ULP errors; 2 fakes a TLS_TX error.
  const int  fault = SSLConfigParams::ktls_test_fault;
  PreparedTx tx;
  Prepare    p = fault == 3 || (fault == 4 && st.flush_attempts == 0) ? Prepare::WANT_WRITE : prepare_tx(ssl, tx);
  if (p != Prepare::OK) {
    BIO_free(sink);
    if (p == Prepare::WANT_WRITE && ++st.flush_attempts < MAX_FLUSH_ATTEMPTS) {
      Metrics::Counter::increment(stats.switch_deferred);
      st.state = ConnState::State::PENDING_FLUSH;
      return {};
    }
    return fallback(Fallback::FLUSH);
  }

  int err = fault == 1 ? EEXIST : fault == 5 ? ENOENT : fault == 6 ? ENOTCONN : enable_ulp(fd);
  if (err != 0) {
    BIO_free(sink);
    Fallback f = classify_ulp_errno(err);
    if (f == Fallback::ULP_UNAVAILABLE) {
      disable_ulp();
    }
    return fallback(f);
  }
  // A failed TLS_TX leaves the ULP with plain TCP operations, so BoringSSL carries on unchanged.
  err = fault == 2 ? EINVAL : set_tx(fd, tx.ci, tx.ci_len);
  if (err != 0) {
    BIO_free(sink);
    return fallback(Fallback::TX_ERROR);
  }

  // Committed: BoringSSL must never write to the socket again.
  commit_tx(ssl, sink, st);
  Metrics::Counter::increment(stats.tx_switched);
  Metrics::Counter::increment(tx.cipher == Cipher::AES_128_GCM ? stats.tx_switched_aes128 :
                              tx.cipher == Cipher::AES_256_GCM ? stats.tx_switched_aes256 :
                                                                 stats.tx_switched_chacha);
  Metrics::Gauge::increment(stats.tx_active);
  Dbg(dbg_ctl_ssl, "kTLS TX on fd=%d seq=%" PRIu64, fd, tx.seq);
  Switched s;
  s.on         = true;
  s.cmsg_flush = caps().cmsg_flush;
  return s;
}

void
send_close_notify(int fd, ConnState &st)
{
  if (st.must_close || st.notify_sent || st.notify_pending) {
    return;
  }
  if (unsent_bytes(fd) > 0) {
    Metrics::Counter::increment(stats.close_with_queue);
  }
  switch (send_close_notify_record(fd)) {
  case Control::OK:
    st.notify_sent = true;
    Metrics::Counter::increment(stats.close_notify_sent);
    break;
  case Control::WOULD_BLOCK:
    st.notify_pending = true;
    Metrics::Counter::increment(stats.close_notify_eagain);
    break;
  case Control::ERROR:
    break;
  }
}
#endif
} // namespace ktls
