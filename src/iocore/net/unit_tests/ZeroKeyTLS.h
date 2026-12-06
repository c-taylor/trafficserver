/** @file

  A kTLS socket with a zero key, and its records opened as the peer would: Linux kTLS with BoringSSL only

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

#include "tscore/ink_config.h"

#if TS_HAS_ATS_KTLS

#include "LoopbackPair.h"
#include "../ktls/Kernel.h"

#include <catch2/catch_test_macros.hpp>

#include <linux/tls.h>
#include <openssl/aead.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#ifndef TCP_ULP
#define TCP_ULP 31
#endif
#ifndef SOL_TLS
#define SOL_TLS 282
#endif

namespace zero_key
{
inline constexpr uint8_t KEY[16]          = {};
inline constexpr uint8_t IV[ktls::IV_LEN] = {};

// kTLS TX with a zero AES-128-GCM key and IV from sequence 0 on @a fd; false without the TLS ULP.
inline bool
enable_tx(int fd)
{
  if (setsockopt(fd, IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")) != 0) {
    return false;
  }
  ktls::CryptoInfo ci;
  const size_t     len = ktls::build_crypto_info(ktls::Cipher::AES_128_GCM, KEY, IV, 0, ci);
  REQUIRE(len != 0);
  REQUIRE(setsockopt(fd, SOL_TLS, TLS_TX, &ci, len) == 0);
  return true;
}

struct Record {
  uint8_t     type;
  std::string plain;
};

// The records in @a wire, opened with the zero key and IV from sequence 0; an empty last entry for bytes that do not open.
inline std::vector<std::optional<Record>>
open_records(const std::vector<uint8_t> &wire)
{
  bssl::ScopedEVP_AEAD_CTX ctx;
  REQUIRE(EVP_AEAD_CTX_init(ctx.get(), EVP_aead_aes_128_gcm(), KEY, sizeof(KEY), EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr));
  std::vector<std::optional<Record>> records;
  uint64_t                           seq = 0;
  for (size_t at = 0; at + SSL3_RT_HEADER_LENGTH <= wire.size(); ++seq) {
    const size_t len = (wire[at + 3] << 8) | wire[at + 4];
    if (at + SSL3_RT_HEADER_LENGTH + len > wire.size()) {
      break;
    }
    uint8_t nonce[ktls::IV_LEN] = {};
    for (size_t i = sizeof(nonce), n = 0; n < sizeof(seq); ++n) {
      nonce[--i] = static_cast<uint8_t>(seq >> (8 * n));
    }
    std::vector<uint8_t> inner(len);
    size_t               inner_len = 0;
    const uint8_t       *header    = wire.data() + at;
    if (header[0] != SSL3_RT_APPLICATION_DATA ||
        !EVP_AEAD_CTX_open(ctx.get(), inner.data(), &inner_len, inner.size(), nonce, sizeof(nonce), header + SSL3_RT_HEADER_LENGTH,
                           len, header, SSL3_RT_HEADER_LENGTH)) {
      ERR_clear_error();
      break;
    }
    // TLSInnerPlaintext: the content, its real type, then zero padding.
    while (inner_len > 0 && inner[inner_len - 1] == 0) {
      --inner_len;
    }
    REQUIRE(inner_len > 0);
    records.push_back(Record{inner[inner_len - 1], std::string(inner.begin(), inner.begin() + inner_len - 1)});
    at += SSL3_RT_HEADER_LENGTH + len;
    if (at == wire.size()) {
      return records;
    }
  }
  // A failed or partial last record.
  records.emplace_back();
  return records;
}

// Append what @a fd has to read within @a ms milliseconds to @a wire.
inline void
read_into(int fd, std::vector<uint8_t> &wire, int ms)
{
  uint8_t buf[65536];
  while (readable_within(fd, ms)) {
    const ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) {
      break;
    }
    wire.insert(wire.end(), buf, buf + n);
  }
}
} // namespace zero_key

#endif
