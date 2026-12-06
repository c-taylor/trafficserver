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
#include <cerrno>
#include <cstring>
#include <iterator>
#include <span>
#include <string_view>
#include <tuple>
#include <vector>

#include "../ktls/KTLS.h"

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
using ktls::cipher_bit;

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

TEST_CASE("kTLS cipher sets", "[ktls]")
{
  constexpr uint8_t AES_128 = cipher_bit(Cipher::AES_128_GCM);
  constexpr uint8_t AES_256 = cipher_bit(Cipher::AES_256_GCM);
  constexpr uint8_t CHACHA  = cipher_bit(Cipher::CHACHA20_POLY1305);
  static_assert((AES_128 & AES_256) == 0 && (AES_128 & CHACHA) == 0 && (AES_256 & CHACHA) == 0);
  static_assert(cipher_bit(Cipher::NONE) != (AES_128 | AES_256 | CHACHA));

  CHECK(ktls::parse_ciphers("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384") == (AES_128 | AES_256));
  CHECK(ktls::parse_ciphers("TLS_CHACHA20_POLY1305_SHA256") == CHACHA);
  CHECK(ktls::parse_ciphers("") == 0);

  // Unknown and empty names are skipped, and unknown ones reported; ',' separates too.
  std::vector<std::string_view> unknown;
  CHECK(ktls::parse_ciphers("ECDHE-RSA-AES128-GCM-SHA256::TLS_AES_128_GCM_SHA256:", &unknown) == AES_128);
  CHECK(unknown == std::vector<std::string_view>{"ECDHE-RSA-AES128-GCM-SHA256"});
  unknown.clear();
  CHECK(ktls::parse_ciphers("TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256,bogus", &unknown) == (AES_128 | CHACHA));
  CHECK(unknown == std::vector<std::string_view>{"bogus"});

  // Spaces and tabs around a name, or a whitespace-only entry.
  unknown.clear();
  CHECK(ktls::parse_ciphers(" \tTLS_AES_256_GCM_SHA384\t : \t ", &unknown) == AES_256);
  CHECK(unknown.empty());
  // A name repeated counts once.
  CHECK(ktls::parse_ciphers("TLS_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256") == AES_128);
  // IANA names are case-sensitive.
  unknown.clear();
  CHECK(ktls::parse_ciphers("tls_aes_128_gcm_sha256", &unknown) == 0);
  CHECK(unknown == std::vector<std::string_view>{"tls_aes_128_gcm_sha256"});

  // The kernel's ciphers as a set.
  ktls::Caps caps;
  CHECK(caps.cipher_set() == 0);
  caps.tx13_aes128 = true;
  CHECK(caps.cipher_set() == AES_128);
  caps.tx13_aes256 = true;
  caps.tx13_chacha = true;
  CHECK(caps.cipher_set() == (AES_128 | AES_256 | CHACHA));
}

TEST_CASE("kTLS mode for new connections", "[ktls]")
{
  using ktls::Mode;
  using ktls::mode_for;
  constexpr uint8_t AES_128 = cipher_bit(Cipher::AES_128_GCM);
  constexpr uint8_t AES_256 = cipher_bit(Cipher::AES_256_GCM);
  constexpr uint8_t CHACHA  = cipher_bit(Cipher::CHACHA20_POLY1305);
  constexpr uint8_t AES     = AES_128 | AES_256;

  ktls::Caps none;
  ktls::Caps tx;
  tx.ulp         = true;
  tx.tx13_aes128 = true;
  ktls::Caps aes256_only;
  aes256_only.ulp         = true;
  aes256_only.tx13_aes256 = true;
  ktls::Caps chacha_only;
  chacha_only.ulp         = true;
  chacha_only.tx13_chacha = true;
  ktls::Caps no_ulp       = tx;
  no_ulp.ulp              = false;
  ktls::Caps no_cipher;
  no_cipher.ulp = true;

  // Off whatever the build and kernel can do.
  CHECK(mode_for(false, true, false, tx, AES) == Mode::NONE);
  CHECK(mode_for(false, false, true, tx, AES) == Mode::NONE);
  // The library's own kTLS wins, kernel probe and cipher set or not.
  CHECK(mode_for(true, true, false, none, 0) == Mode::LIBRARY);
  CHECK(mode_for(true, true, true, tx, AES) == Mode::LIBRARY);
  // ATS-managed TX needs the build, the ULP and a configured cipher the kernel accepts.
  CHECK(mode_for(true, false, true, tx, AES) == Mode::ATS);
  CHECK(mode_for(true, false, false, tx, AES) == Mode::NONE);
  CHECK(mode_for(true, false, true, no_ulp, AES) == Mode::NONE);
  CHECK(mode_for(true, false, true, no_cipher, AES) == Mode::NONE);
  CHECK(mode_for(true, false, true, aes256_only, AES) == Mode::ATS);
  CHECK(mode_for(true, false, true, aes256_only, AES_128) == Mode::NONE);
  CHECK(mode_for(true, false, true, chacha_only, AES) == Mode::NONE);
  CHECK(mode_for(true, false, true, chacha_only, AES | CHACHA) == Mode::ATS);
  // An empty set, as from an unparsable proxy.config.ssl.ktls.ciphers.
  CHECK(mode_for(true, false, true, tx, 0) == Mode::NONE);
  static_assert(mode_for(true, false, true, ktls::Caps{true, true}, AES_128) == Mode::ATS);
}

TEST_CASE("kTLS per-SNI precedence", "[ktls]")
{
  using ktls::Mode;
  using ktls::Policy;
  constexpr uint8_t AES_128 = cipher_bit(Cipher::AES_128_GCM);
  ktls::Caps        tx;
  tx.ulp         = true;
  tx.tx13_aes128 = true;
  ktls::Caps none;

  // Availability ignores proxy.config.ssl.ktls.enabled; the default mode is exactly mode_for().
  for (bool enabled : {false, true}) {
    for (bool library : {false, true}) {
      for (bool ats : {false, true}) {
        for (const ktls::Caps &c : {tx, none}) {
          for (uint8_t ciphers : {AES_128, uint8_t{0}}) {
            const Policy p = ktls::policy_for(enabled, library, ats, c, ciphers);
            CHECK(p.available == ktls::mode_for(true, library, ats, c, ciphers));
            CHECK(p.by_default == enabled);
            CHECK(p.default_mode() == ktls::mode_for(enabled, library, ats, c, ciphers));
          }
        }
      }
    }
  }

  // sni.yaml wins either way; unset follows the record.
  for (bool enabled : {false, true}) {
    const Policy p = ktls::policy_for(enabled, false, true, tx, AES_128);
    CHECK(p.for_connection(true) == Mode::ATS);
    CHECK(p.for_connection(false) == Mode::NONE);
    CHECK(p.for_connection(std::nullopt) == p.default_mode());
    // Only false, and only where ATS could switch, counts as sni_disabled.
    CHECK(p.sni_disabled(false));
    CHECK_FALSE(p.sni_disabled(true));
    CHECK_FALSE(p.sni_disabled(std::nullopt));
  }
  // sni.yaml cannot enable what the library, build or kernel cannot do.
  CHECK(ktls::policy_for(false, false, true, none, AES_128).for_connection(true) == Mode::NONE);
  CHECK(ktls::policy_for(false, false, false, tx, AES_128).for_connection(true) == Mode::NONE);
  CHECK_FALSE(ktls::policy_for(true, false, true, none, AES_128).sni_disabled(false));
  // OpenSSL: the library's kTLS, per name too; no ATS switch for false to skip.
  CHECK(ktls::policy_for(false, true, false, none, 0).for_connection(true) == Mode::LIBRARY);
  CHECK_FALSE(ktls::policy_for(true, true, false, none, 0).sni_disabled(false));
  static_assert(Policy{Mode::ATS, false}.for_connection(true) == Mode::ATS);
  static_assert(Policy{Mode::ATS, true}.for_connection(false) == Mode::NONE);
}

TEST_CASE("kTLS for sni.yaml ktls: true names", "[ktls]")
{
  using ktls::Mode;
  using ktls::named_mode;
  using ktls::NamedMode;
  constexpr ktls::Policy ats{Mode::ATS, false}, library{Mode::LIBRARY, false}, none{Mode::NONE, false};

  CHECK(named_mode(ats, false, false, true, false) == NamedMode::UNUSED);
  CHECK(named_mode(ats, true, false, true, false) == NamedMode::ATS);
  // ATS swaps the corking BIO for its own at the switch.
  CHECK(named_mode(ats, true, false, true, true) == NamedMode::ATS);
  CHECK(named_mode(library, true, true, false, false) == NamedMode::LIBRARY);
  CHECK(named_mode(library, true, true, false, true) == NamedMode::CORKED);
  // Built, but the kernel or the cipher set rules it out.
  CHECK(named_mode(none, true, false, true, false) == NamedMode::KERNEL);
  // BoringSSL configured with -DENABLE_ATS_KTLS=OFF, or a library without kTLS.
  CHECK(named_mode(none, true, false, false, false) == NamedMode::UNSUPPORTED);
}

TEST_CASE("kTLS load updates: probe and warnings", "[ktls]")
{
  using ktls::NamedMode;
  constexpr bool  LIBRARY = true, ATS = true;
  ktls::LoadState s;

  SECTION("Record at 0: no probe before sni.yaml has loaded, then one for a ktls: true name")
  {
    ktls::LoadStep step = ktls::on_load(s, false, std::nullopt, !LIBRARY, ATS);
    CHECK_FALSE(step.probe.has_value());
    CHECK_FALSE(step.warn_settings);
    step = ktls::on_load(s, std::nullopt, true, !LIBRARY, ATS);
    CHECK(step.probe == true);
    CHECK(step.warn_settings);
    // An SSL reload keeps the sni.yaml answer, and warns no more.
    step = ktls::on_load(s, false, std::nullopt, !LIBRARY, ATS);
    CHECK(step.probe == true);
    CHECK_FALSE(step.warn_settings);
    // Removing the name unwants it; adding it back warns again.
    step = ktls::on_load(s, std::nullopt, false, !LIBRARY, ATS);
    CHECK(step.probe == false);
    CHECK_FALSE(step.warn_settings);
    CHECK(ktls::on_load(s, std::nullopt, true, !LIBRARY, ATS).warn_settings);
  }
  SECTION("Record at 0 and no ktls: true name: sni.yaml's load says not wanted")
  {
    ktls::on_load(s, false, std::nullopt, !LIBRARY, ATS);
    const ktls::LoadStep step = ktls::on_load(s, std::nullopt, false, !LIBRARY, ATS);
    CHECK(step.probe == false);
    CHECK_FALSE(step.warn_settings);
  }
  SECTION("Record at 1: probed at once; a name adds nothing, and turning the record off keeps the name's want")
  {
    ktls::LoadStep step = ktls::on_load(s, true, std::nullopt, !LIBRARY, ATS);
    CHECK(step.probe == true);
    CHECK(step.warn_settings);
    CHECK_FALSE(ktls::on_load(s, std::nullopt, true, !LIBRARY, ATS).warn_settings);
    step = ktls::on_load(s, false, std::nullopt, !LIBRARY, ATS);
    CHECK(step.probe == true);
    CHECK_FALSE(step.warn_settings);
  }
  SECTION("Settings warnings are for ATS-managed kTLS only")
  {
    CHECK_FALSE(ktls::on_load(s, true, true, LIBRARY, !ATS).warn_settings);
    CHECK_FALSE(ktls::on_load(s, true, true, !LIBRARY, !ATS).warn_settings);
  }
  SECTION("The named mode logs once per change, and not while no name wants kTLS")
  {
    CHECK_FALSE(ktls::note_named(s, NamedMode::UNUSED));
    CHECK(ktls::note_named(s, NamedMode::ATS));
    CHECK_FALSE(ktls::note_named(s, NamedMode::ATS));
    CHECK(ktls::note_named(s, NamedMode::KERNEL));
    CHECK_FALSE(ktls::note_named(s, NamedMode::UNUSED));
    CHECK(ktls::note_named(s, NamedMode::KERNEL));
  }
}

TEST_CASE("kTLS fallback counters", "[ktls]")
{
  using ktls::Fallback;
  using Counter               = ts::Metrics::Counter::AtomicType;
  const ktls::Stats saved     = ktls::stats;
  const Fallback    counted[] = {
    Fallback::VERSION,         Fallback::CIPHER,        Fallback::EARLY_DATA, Fallback::RECORD_SIZE, Fallback::TUNNEL,
    Fallback::ULP_UNAVAILABLE, Fallback::NOT_CONNECTED, Fallback::ULP_ERROR,  Fallback::TX_ERROR,    Fallback::FLUSH};
  Counter *ktls::Stats::*fields[] = {&ktls::Stats::fallback_version,       &ktls::Stats::fallback_cipher,
                                     &ktls::Stats::fallback_early_data,    &ktls::Stats::fallback_record_size,
                                     &ktls::Stats::fallback_tunnel,        &ktls::Stats::fallback_ulp_unavailable,
                                     &ktls::Stats::fallback_not_connected, &ktls::Stats::fallback_ulp_error,
                                     &ktls::Stats::fallback_tx_error,      &ktls::Stats::fallback_flush};
  static_assert(std::size(counted) == std::size(fields));
  Counter counters[std::size(fields)];
  for (size_t i = 0; i < std::size(fields); ++i) {
    ktls::stats.*fields[i] = &counters[i];
  }

  // Each reason increments exactly its own counter.
  for (size_t i = 0; i < std::size(counted); ++i) {
    CAPTURE(i);
    ktls::count_fallback(counted[i]);
    for (size_t j = 0; j < std::size(counters); ++j) {
      CHECK(counters[j].load() == (j == i ? 1 : 0));
      counters[j].store(0);
    }
  }
  // NONE and a pending write retry count nothing.
  ktls::count_fallback(Fallback::NONE);
  ktls::count_fallback(Fallback::PENDING_WRITE);
  for (auto &c : counters) {
    CHECK(c.load() == 0);
  }
  ktls::stats = saved;
}

TEST_CASE("kTLS switch eligibility", "[ktls]")
{
  using ktls::Fallback;
  ktls::Caps caps;
  caps.ulp         = true;
  caps.tx13_aes128 = true;
  ktls::Eligibility e;
  e.inbound = true;
  e.version = ktls::TLS_1_3_VERSION_NUMBER;
  e.cipher  = Cipher::AES_128_GCM;
  e.allowed = cipher_bit(Cipher::AES_128_GCM) | cipher_bit(Cipher::AES_256_GCM);
  CHECK(ktls::check_eligibility(e, caps) == Fallback::NONE);

  auto with = [&](auto change) {
    ktls::Eligibility x = e;
    change(x);
    return ktls::check_eligibility(x, caps);
  };
  CHECK(with([](auto &x) { x.inbound = false; }) == Fallback::TUNNEL);
  CHECK(with([](auto &x) { x.tunnel = true; }) == Fallback::TUNNEL);
  // TLS 1.2.
  CHECK(with([](auto &x) { x.version = ktls::TLS_1_3_VERSION_NUMBER - 1; }) == Fallback::VERSION);
  CHECK(with([](auto &x) { x.in_init = true; }) == Fallback::EARLY_DATA);
  CHECK(with([](auto &x) { x.early_data = true; }) == Fallback::EARLY_DATA);
  // Allowed but not supported by the kernel, supported but not allowed, and unknown.
  CHECK(with([](auto &x) { x.cipher = Cipher::AES_256_GCM; }) == Fallback::CIPHER);
  CHECK(with([](auto &x) { x.allowed = cipher_bit(Cipher::AES_256_GCM); }) == Fallback::CIPHER);
  CHECK(with([](auto &x) { x.cipher = Cipher::NONE; }) == Fallback::CIPHER);
  // Dynamic record sizing, and a fixed size.
  CHECK(with([](auto &x) { x.max_record = -1; }) == Fallback::RECORD_SIZE);
  CHECK(with([](auto &x) { x.max_record = ktls::MAX_RECORD_PAYLOAD; }) == Fallback::RECORD_SIZE);
  CHECK(with([](auto &x) { x.redo_write = 1; }) == Fallback::PENDING_WRITE);
  caps.ulp = false;
  CHECK(ktls::check_eligibility(e, caps) == Fallback::ULP_UNAVAILABLE);

  CHECK(ktls::classify_ulp_errno(ENOENT) == Fallback::ULP_UNAVAILABLE);
  CHECK(ktls::classify_ulp_errno(ENOPROTOOPT) == Fallback::ULP_UNAVAILABLE);
  CHECK(ktls::classify_ulp_errno(ENOTCONN) == Fallback::NOT_CONNECTED);
  CHECK(ktls::classify_ulp_errno(EEXIST) == Fallback::ULP_ERROR);
}

TEST_CASE("kTLS reconcile and the write gate", "[ktls]")
{
  using Counter           = ts::Metrics::Counter::AtomicType;
  const ktls::Stats saved = ktls::stats;
  Counter           forced, unexpected;
  ktls::stats.close_forced                = &forced;
  ktls::stats.close_unexpected_bssl_write = &unexpected;

  // Nothing written by BoringSSL: nothing changes.
  ktls::ConnState st;
  ktls::reconcile(st);
  CHECK_FALSE(st.must_close);
  CHECK_FALSE(ktls::writes_refused(st));

  // Bytes in the sink without a msg callback write: unexplained, counted once.
  st.sink_seen = 5;
  ktls::reconcile(st);
  ktls::reconcile(st);
  CHECK(st.must_close);
  CHECK(unexpected.load() == 1);
  CHECK(forced.load() == 0);
  CHECK(ktls::writes_refused(st));

  // A write the msg callback saw: a forced close, counted once.
  ktls::ConnState seen;
  seen.explained = true;
  ktls::reconcile(seen);
  seen.sink_seen = 24;
  ktls::reconcile(seen);
  CHECK(seen.must_close);
  CHECK(forced.load() == 1);
  CHECK(unexpected.load() == 1);
  ktls::stats = saved;

  // No application data once close_notify went out or is queued.
  ktls::ConnState sent;
  sent.notify_sent = true;
  CHECK(ktls::writes_refused(sent));
  ktls::ConnState pending;
  pending.notify_pending = true;
  CHECK(ktls::writes_refused(pending));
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

  // The cap gauges publish the last probe, registered or not when it ran.
  if (ktls::stats.cap_probed == nullptr) {
    ktls::register_stats();
  }
  REQUIRE(ktls::stats.cap_probed != nullptr);
  auto gauge = [](ts::Metrics::Gauge::AtomicType *g) { return ts::Metrics::Gauge::load(g); };
  CHECK(gauge(ktls::stats.cap_probed) == 1);
  CHECK(gauge(ktls::stats.cap_ulp) == c.ulp);
  CHECK(gauge(ktls::stats.cap_tx13_aes128) == c.tx13_aes128);
  CHECK(gauge(ktls::stats.cap_tx13_aes256) == c.tx13_aes256);
  CHECK(gauge(ktls::stats.cap_tx13_chacha) == c.tx13_chacha);
  CHECK(gauge(ktls::stats.cap_tx_rekey) == c.tx_rekey);
  CHECK(gauge(ktls::stats.cap_tx_max_payload) == c.tx_max_payload);
  CHECK(gauge(ktls::stats.cap_cmsg_flush) == c.cmsg_flush);

  // A runtime ENOENT from TCP_ULP clears ulp until restart, through later probes too; last here, as it lasts for the process.
  ktls::disable_ulp();
  CHECK_FALSE(ktls::caps().ulp);
  CHECK(gauge(ktls::stats.cap_ulp) == 0);
  ktls::startup(false);
  ktls::startup(true);
  CHECK(probe_count() == before + 3);
  CHECK_FALSE(ktls::caps().ulp);
  CHECK(gauge(ktls::stats.cap_ulp) == 0);
  CHECK(ktls::caps().tx13_aes128 == c.tx13_aes128);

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
  // Not built: nothing is ever probed, and no cap gauge exists.
  ktls::startup(true);
  CHECK(probe_count() == 0);
  CHECK(ktls::caps() == ktls::Caps{});
  ktls::register_stats();
  CHECK(ktls::stats.cap_probed == nullptr);
#endif
}

TEST_CASE("kTLS sendmsg plan", "[ktls]")
{
  using ktls::plan_send;
  constexpr int64_t R = ktls::MAX_RECORD_PAYLOAD;

  // Push pass: up to the last record boundary with MSG_MORE, the final record without.
  auto p = plan_send(0, 5 * R + 100, false);
  CHECK(p.len == 5 * R);
  CHECK(p.more);
  p = plan_send(0, 100, false);
  CHECK(p.len == 100);
  CHECK_FALSE(p.more);
  // An exact multiple keeps its last full record for the closing call.
  p = plan_send(0, 3 * R, false);
  CHECK(p.len == 2 * R);
  CHECK(p.more);
  // An open record shifts the boundary.
  p = plan_send(1000, 2 * R, false);
  CHECK(p.len == 2 * R - 1000);
  CHECK(p.more);
  CHECK((1000 + p.len) % R == 0);
  p = plan_send(1000, R - 1000, false);
  CHECK(p.len == R - 1000);
  CHECK_FALSE(p.more);

  // More to come from the protocol: everything with MSG_MORE.
  p = plan_send(0, 3 * R + 7, true);
  CHECK(p.len == 3 * R + 7);
  CHECK(p.more);

  // MSG_MORE per call: the boundary call of a push pass and any call short of its plan carry it; the closing record's call does
  // not.
  CHECK(ktls::send_more(plan_send(0, 5 * R + 100, false), 5 * R));
  CHECK_FALSE(ktls::send_more(plan_send(0, 100, false), 100));
  CHECK(ktls::send_more(plan_send(0, 100, false), 60));
  CHECK(ktls::send_more(plan_send(0, 3 * R + 7, true), 3 * R + 7));

  // The open estimate: a full call without MSG_MORE closes the record; MSG_MORE and short calls leave it open.
  CHECK(ktls::advance_open(0, 100, 100, false) == 0);
  CHECK(ktls::advance_open(0, 5 * R, 5 * R, true) == 0);
  CHECK(ktls::advance_open(0, R + 10, R + 10, true) == 10);
  CHECK(ktls::advance_open(10, 50, 100, false) == 60);
  CHECK(ktls::advance_open(R - 5, 10, 10, true) == 5);
}

TEST_CASE("kTLS close: an open record is pushed unless close_notify does it or the close is forced", "[ktls]")
{
  ktls::ConnState st;
  CHECK(ktls::close_flushes_record(st, true, true));
  // Nothing open: no syscall.
  CHECK_FALSE(ktls::close_flushes_record(st, false, true));
  // Without cmsg flush no pass leaves a record open, and the cmsg would push nothing.
  CHECK_FALSE(ktls::close_flushes_record(st, true, false));

  st.must_close = true;
  CHECK_FALSE(ktls::close_flushes_record(st, true, true));
  st             = {};
  st.notify_sent = true;
  CHECK_FALSE(ktls::close_flushes_record(st, true, true));
  st = {};
  // The drainer sends close_notify, which pushes the record first.
  st.notify_pending = true;
  CHECK_FALSE(ktls::close_flushes_record(st, true, true));
}
