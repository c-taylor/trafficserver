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

#pragma once

#include "KTLS.h"

#include <openssl/ssl.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace ktls
{
/// HKDF-Expand-Label (RFC 8446 section 7.1) with an empty context.
bool hkdf_expand_label(const EVP_MD *md, std::span<const uint8_t> secret, std::string_view label, std::span<uint8_t> out);

/// Record key and IV for @a c from a TLS 1.3 traffic secret, as BoringSSL derives them.
bool derive_key_iv(const EVP_MD *md, std::span<const uint8_t> secret, Cipher c, std::span<uint8_t> key, std::span<uint8_t> iv);

/// TLS_TX parameters for a connection; holds key material, so it is neither copied nor moved, and is cleansed on destruction.
struct PreparedTx {
  CryptoInfo ci{};
  size_t     ci_len = 0;
  Cipher     cipher = Cipher::NONE;
  uint64_t   seq    = 0;

  PreparedTx()                              = default;
  PreparedTx(const PreparedTx &)            = delete;
  PreparedTx &operator=(const PreparedTx &) = delete;
  ~PreparedTx();
};

enum class Prepare { OK, WANT_WRITE, FAILED };

/// Flush BoringSSL's pending records, then snapshot the write sequence and traffic secret of the completed TLS 1.3 handshake on
/// @a ssl and derive its TLS_TX parameters into @a out. Fails, with the error queue cleared, if a partial SSL_write is outstanding.
///
/// No SSL call may come between OK and TLS_TX. Once TLS_TX succeeds BoringSSL must never seal another record on @a ssl: the
/// kernel owns the write sequence, so a KeyUpdate response, alert or close_notify from BoringSSL would reuse an AEAD nonce. The
/// caller's write path must fail closed, for example a write BIO that refuses every write.
Prepare prepare_tx(SSL *ssl, PreparedTx &out);

/// Flush attempts a switch makes, each ending in WANT_WRITE, before it gives up.
constexpr uint8_t MAX_FLUSH_ATTEMPTS = 3;

/// A BIO that discards writes, counting their bytes in @a *seen, and refuses reads.
BIO *new_sink_bio(uint64_t *seen);

/// After TLS_TX: give @a ssl the write BIO @a sink and a quiet shutdown, watch it with note_message(), and mark @a st TX.
void commit_tx(SSL *ssl, BIO *sink, ConnState &st);

/// The msg callback of a switched connection: note any BoringSSL handshake or alert write in @a st, and count peer KeyUpdates.
void note_message(ConnState &st, int write_p, int content_type, std::span<const uint8_t> msg);
} // namespace ktls
