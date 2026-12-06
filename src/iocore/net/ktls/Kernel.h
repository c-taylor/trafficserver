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

#pragma once

#include "tscore/ink_config.h"

#include <cstddef>
#include <cstdint>
#include <span>

namespace ktls
{
/// TLS 1.3 cipher suites the kernel can encrypt.
enum class Cipher : uint8_t { NONE, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305 };

/// IANA ids of the TLS 1.3 cipher suites (RFC 8446 appendix B.4).
constexpr uint16_t SUITE_AES_128_GCM_SHA256       = 0x1301;
constexpr uint16_t SUITE_AES_256_GCM_SHA384       = 0x1302;
constexpr uint16_t SUITE_CHACHA20_POLY1305_SHA256 = 0x1303;

/// Map an IANA cipher suite id to a Cipher.
Cipher cipher_from_protocol_id(uint16_t id);

/// Record key length for @a c; 0 for Cipher::NONE.
size_t key_len(Cipher c);

/// TLS 1.3 record IV length.
constexpr size_t IV_LEN = 12;

// POD mirrors of linux/tls.h, so the builder and its tests build on any platform.
constexpr uint16_t TLS_1_3_VERSION_NUMBER   = 0x0304;
constexpr uint16_t CIPHER_AES_GCM_128       = 51;
constexpr uint16_t CIPHER_AES_GCM_256       = 52;
constexpr uint16_t CIPHER_CHACHA20_POLY1305 = 54;

struct CryptoInfoHeader {
  uint16_t version;
  uint16_t cipher_type;
};
struct CryptoInfoAesGcm128 {
  CryptoInfoHeader info;
  uint8_t          iv[8];
  uint8_t          key[16];
  uint8_t          salt[4];
  uint8_t          rec_seq[8];
};
struct CryptoInfoAesGcm256 {
  CryptoInfoHeader info;
  uint8_t          iv[8];
  uint8_t          key[32];
  uint8_t          salt[4];
  uint8_t          rec_seq[8];
};
struct CryptoInfoChacha20Poly1305 {
  CryptoInfoHeader info;
  uint8_t          iv[12];
  uint8_t          key[32];
  uint8_t          rec_seq[8];
};
static_assert(sizeof(CryptoInfoAesGcm128) == 40);
static_assert(sizeof(CryptoInfoAesGcm256) == 56);
static_assert(sizeof(CryptoInfoChacha20Poly1305) == 56);

union CryptoInfo {
  CryptoInfoHeader           info;
  CryptoInfoAesGcm128        aes128;
  CryptoInfoAesGcm256        aes256;
  CryptoInfoChacha20Poly1305 chacha;
};

/// Fill @a out for TLS 1.3 TLS_TX from the record key, IV and next write sequence number; returns its size, or 0 with @a out
/// zeroed on bad lengths.
size_t build_crypto_info(Cipher c, std::span<const uint8_t> key, std::span<const uint8_t> iv, uint64_t seq, CryptoInfo &out);

/// Kernel capabilities, probed on loopback sockets by startup().
struct Caps {
  bool ulp            = false; ///< TCP_ULP "tls" works.
  bool tx13_aes128    = false;
  bool tx13_aes256    = false;
  bool tx13_chacha    = false;
  bool tx_rekey       = false; ///< A second TLS_TX is accepted.
  bool tx_max_payload = false; ///< TLS_TX_MAX_PAYLOAD_LEN exists.
  bool cmsg_flush     = false; ///< A zero-length type-23 cmsg closes the open record.

  bool supports(Cipher c) const;
  constexpr bool
  any_tx() const
  {
    return tx13_aes128 || tx13_aes256 || tx13_chacha;
  }
  bool operator==(const Caps &) const = default;
};

/// The last probe's capabilities; all false before the first probe or where ATS kTLS is not built.
Caps caps();

/// Probe the kernel if @a wanted and the previous call was not, then log the capabilities; an unwanted call probes nothing and
/// leaves caps() as the last probe found them. No-op where ATS kTLS is not built.
void startup(bool wanted);

namespace detail
{
  /// Probes run so far.
  unsigned probe_count();
} // namespace detail
} // namespace ktls
