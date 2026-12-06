/** @file

  Catch based unit tests for the ATS-managed kTLS kernel layer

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

#include <algorithm>
#include <cstring>
#include <span>
#include <tuple>
#include <vector>

#include "../ktls/Kernel.h"

#if TS_HAS_ATS_KTLS
#include "LoopbackPair.h"
#include <linux/tls.h>

#ifndef TCP_ULP
#define TCP_ULP 31
#endif
#ifndef SOL_TLS
#define SOL_TLS 282
#endif
#endif

using ktls::Cipher;

namespace
{
bool
all_zero(const ktls::CryptoInfo &ci)
{
  const auto *bytes = reinterpret_cast<const uint8_t *>(&ci);
  return std::all_of(bytes, bytes + sizeof(ci), [](uint8_t b) { return b == 0; });
}
} // namespace

TEST_CASE("kTLS cipher suites", "[ktls]")
{
  CHECK(ktls::cipher_from_protocol_id(ktls::SUITE_AES_128_GCM_SHA256) == Cipher::AES_128_GCM);
  CHECK(ktls::cipher_from_protocol_id(ktls::SUITE_AES_256_GCM_SHA384) == Cipher::AES_256_GCM);
  CHECK(ktls::cipher_from_protocol_id(ktls::SUITE_CHACHA20_POLY1305_SHA256) == Cipher::CHACHA20_POLY1305);
  // TLS 1.2 ECDHE-RSA-AES128-GCM-SHA256 (RFC 5289).
  CHECK(ktls::cipher_from_protocol_id(0xc02f) == Cipher::NONE);

  CHECK(ktls::key_len(Cipher::AES_128_GCM) == 16);
  CHECK(ktls::key_len(Cipher::AES_256_GCM) == 32);
  CHECK(ktls::key_len(Cipher::CHACHA20_POLY1305) == 32);
  CHECK(ktls::key_len(Cipher::NONE) == 0);

  ktls::Caps aes256;
  aes256.tx13_aes256 = true;
  CHECK(aes256.supports(Cipher::AES_256_GCM));
  CHECK_FALSE(aes256.supports(Cipher::AES_128_GCM));
  CHECK_FALSE(aes256.supports(Cipher::CHACHA20_POLY1305));
  CHECK_FALSE(aes256.supports(Cipher::NONE));
  ktls::Caps chacha;
  chacha.tx13_chacha = true;
  CHECK(chacha.supports(Cipher::CHACHA20_POLY1305));
  CHECK_FALSE(chacha.supports(Cipher::AES_128_GCM));
  CHECK_FALSE(chacha.supports(Cipher::AES_256_GCM));
}

TEST_CASE("kTLS crypto_info builder", "[ktls]")
{
  std::vector<uint8_t> key(ktls::key_len(Cipher::AES_128_GCM)), iv(ktls::IV_LEN);
  for (size_t i = 0; i < key.size(); ++i) {
    key[i] = static_cast<uint8_t>(i);
  }
  for (size_t i = 0; i < iv.size(); ++i) {
    iv[i] = static_cast<uint8_t>(0xa0 + i);
  }
  ktls::CryptoInfo ci;
  // A sequence number with a distinct value in every byte, to catch byte order.
  constexpr uint64_t seq       = 0x0102030405060708ULL;
  const uint8_t      be_seq[8] = {1, 2, 3, 4, 5, 6, 7, 8};

  REQUIRE(ktls::build_crypto_info(Cipher::AES_128_GCM, key, iv, seq, ci) == sizeof(ktls::CryptoInfoAesGcm128));
  CHECK(ci.info.version == ktls::TLS_1_3_VERSION_NUMBER);
  CHECK(ci.info.cipher_type == ktls::CIPHER_AES_GCM_128);
  CHECK(std::memcmp(ci.aes128.salt, iv.data(), sizeof(ci.aes128.salt)) == 0);
  CHECK(std::memcmp(ci.aes128.iv, iv.data() + sizeof(ci.aes128.salt), sizeof(ci.aes128.iv)) == 0);
  CHECK(std::memcmp(ci.aes128.key, key.data(), key.size()) == 0);
  CHECK(std::memcmp(ci.aes128.rec_seq, be_seq, sizeof(be_seq)) == 0);

  std::vector<uint8_t> key32(ktls::key_len(Cipher::AES_256_GCM), 0x5a);
  REQUIRE(ktls::build_crypto_info(Cipher::AES_256_GCM, key32, iv, seq, ci) == sizeof(ktls::CryptoInfoAesGcm256));
  CHECK(ci.info.version == ktls::TLS_1_3_VERSION_NUMBER);
  CHECK(ci.info.cipher_type == ktls::CIPHER_AES_GCM_256);
  CHECK(std::memcmp(ci.aes256.salt, iv.data(), sizeof(ci.aes256.salt)) == 0);
  CHECK(std::memcmp(ci.aes256.iv, iv.data() + sizeof(ci.aes256.salt), sizeof(ci.aes256.iv)) == 0);
  CHECK(std::memcmp(ci.aes256.key, key32.data(), key32.size()) == 0);
  CHECK(std::memcmp(ci.aes256.rec_seq, be_seq, sizeof(be_seq)) == 0);

  REQUIRE(ktls::build_crypto_info(Cipher::CHACHA20_POLY1305, key32, iv, seq, ci) == sizeof(ktls::CryptoInfoChacha20Poly1305));
  CHECK(ci.info.version == ktls::TLS_1_3_VERSION_NUMBER);
  CHECK(ci.info.cipher_type == ktls::CIPHER_CHACHA20_POLY1305);
  // ChaCha20 has no salt: the whole IV goes in iv.
  CHECK(std::memcmp(ci.chacha.iv, iv.data(), sizeof(ci.chacha.iv)) == 0);
  CHECK(std::memcmp(ci.chacha.key, key32.data(), key32.size()) == 0);
  CHECK(std::memcmp(ci.chacha.rec_seq, be_seq, sizeof(be_seq)) == 0);

  // The first record of an epoch.
  REQUIRE(ktls::build_crypto_info(Cipher::AES_128_GCM, key, iv, 0, ci) != 0);
  const uint8_t zero_seq[8] = {};
  CHECK(std::memcmp(ci.aes128.rec_seq, zero_seq, sizeof(zero_seq)) == 0);

  // Wrong key or IV lengths are refused, and leave no key material behind.
  const std::span<const uint8_t> short_iv = std::span<const uint8_t>(iv).first(8);
  for (auto [c, k, v] : {
         std::tuple{Cipher::AES_128_GCM, std::span<const uint8_t>(key32), std::span<const uint8_t>(iv)},
         std::tuple{Cipher::AES_128_GCM, std::span<const uint8_t>(key),   short_iv                    },
         std::tuple{Cipher::AES_256_GCM, std::span<const uint8_t>(key),   std::span<const uint8_t>(iv)},
         std::tuple{Cipher::NONE,        std::span<const uint8_t>(key),   std::span<const uint8_t>(iv)},
         std::tuple{Cipher::NONE,        std::span<const uint8_t>(),      std::span<const uint8_t>(iv)}
  }) {
    std::memset(&ci, 0xff, sizeof(ci));
    CHECK(ktls::build_crypto_info(c, k, v, seq, ci) == 0);
    CHECK(all_zero(ci));
  }
}

TEST_CASE("kTLS kernel probe", "[ktls]")
{
  using ktls::detail::probe_count;

  // Nothing else in this binary probes: before the first probe every capability reads false.
  if (probe_count() == 0) {
    CHECK(ktls::caps() == ktls::Caps{});
  }
  const unsigned before = probe_count();
  ktls::startup(false);
  CHECK(probe_count() == before);

#if TS_HAS_ATS_KTLS
  // Off then on probes; on again does not, and off keeps the last probe's result.
  ktls::startup(true);
  CHECK(probe_count() == before + 1);
  const ktls::Caps c = ktls::caps();
  ktls::startup(true);
  CHECK(probe_count() == before + 1);
  ktls::startup(false);
  CHECK(probe_count() == before + 1);
  CHECK(ktls::caps() == c);
  ktls::startup(true);
  CHECK(probe_count() == before + 2);

  // Implications the probe must keep.
  if (c.any_tx() || c.cmsg_flush) {
    CHECK(c.ulp);
  }
  if (c.tx_rekey || c.tx_max_payload || c.cmsg_flush) {
    CHECK(c.tx13_aes128);
  }

  // An independent check of TCP_ULP: a probe that wrongly found no ULP would otherwise only skip.
  bool ulp = false;
  {
    LoopbackPair pair;
    ulp = setsockopt(pair.client, IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")) == 0;
  }
  CHECK(c.ulp == ulp);
  if (!ulp) {
    SKIP("no kernel TLS ULP; load the tls module");
  }

  // TLS_TX per cipher, checked by reading the installed parameters back: getsockopt(SOL_TLS, TLS_TX) succeeds only with keys in.
  for (Cipher cipher : {Cipher::AES_128_GCM, Cipher::AES_256_GCM, Cipher::CHACHA20_POLY1305}) {
    CAPTURE(static_cast<int>(cipher));
    const std::vector<uint8_t> key(ktls::key_len(cipher), 0x11), iv(ktls::IV_LEN, 0x22);
    ktls::CryptoInfo           ci;
    const size_t               len = ktls::build_crypto_info(cipher, key, iv, 0, ci);
    REQUIRE(len != 0);
    LoopbackPair pair;
    REQUIRE(setsockopt(pair.client, IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")) == 0);
    const bool installed = setsockopt(pair.client, SOL_TLS, TLS_TX, &ci, len) == 0;
    CHECK(c.supports(cipher) == installed);
    if (installed) {
      // The header alone, which every kernel with TLS_TX returns.
      ktls::CryptoInfoHeader back{};
      socklen_t              back_len = sizeof(back);
      REQUIRE(getsockopt(pair.client, SOL_TLS, TLS_TX, &back, &back_len) == 0);
      CHECK(back.version == ktls::TLS_1_3_VERSION_NUMBER);
      CHECK(back.cipher_type == ci.info.cipher_type);
    }
  }
#else
  // Not built: nothing is ever probed.
  ktls::startup(true);
  CHECK(probe_count() == 0);
  CHECK(ktls::caps() == ktls::Caps{});
#endif
}
