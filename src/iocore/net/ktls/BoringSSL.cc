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

#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>

#include <cstring>
#include <limits>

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
} // namespace ktls
