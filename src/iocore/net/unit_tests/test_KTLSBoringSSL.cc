/** @file

  Catch based unit tests for the ATS-managed kTLS BoringSSL layer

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
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_adapters.hpp>

#include <cstring>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

#include "../ktls/BoringSSL.h"

#include <openssl/aead.h>
#include <openssl/bio.h>
#include <openssl/bytestring.h>
#include <openssl/digest.h>
#include <openssl/ec_key.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/x509.h>

using ktls::Cipher;

static_assert(!std::is_copy_constructible_v<ktls::PreparedTx> && !std::is_copy_assignable_v<ktls::PreparedTx> &&
              !std::is_move_constructible_v<ktls::PreparedTx> && !std::is_move_assignable_v<ktls::PreparedTx>);

namespace
{
std::vector<uint8_t>
hex(std::string_view s)
{
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < s.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(std::stoi(std::string(s.substr(i, 2)), nullptr, 16)));
  }
  return out;
}

// HKDF-Expand-Label with the HkdfLabel of RFC 8446 section 7.1 encoded by BoringSSL's CBB, independently of the code under test.
std::vector<uint8_t>
reference_expand_label(const EVP_MD *md, std::span<const uint8_t> secret, std::string_view label, size_t len)
{
  const std::string full = "tls13 " + std::string(label);
  bssl::ScopedCBB   cbb;
  CBB               label_cbb, context_cbb;
  REQUIRE(CBB_init(cbb.get(), 0));
  REQUIRE(CBB_add_u16(cbb.get(), static_cast<uint16_t>(len)));
  REQUIRE(CBB_add_u8_length_prefixed(cbb.get(), &label_cbb));
  REQUIRE(CBB_add_bytes(&label_cbb, reinterpret_cast<const uint8_t *>(full.data()), full.size()));
  REQUIRE(CBB_add_u8_length_prefixed(cbb.get(), &context_cbb));
  REQUIRE(CBB_flush(cbb.get()));
  std::vector<uint8_t> out(len);
  REQUIRE(HKDF_expand(out.data(), out.size(), md, secret.data(), secret.size(), CBB_data(cbb.get()), CBB_len(cbb.get())));
  return out;
}
} // namespace

TEST_CASE("kTLS HKDF-Expand-Label known answers", "[ktls]")
{
  uint8_t key[32], iv[ktls::IV_LEN];

  // RFC 8448 section 3, "{server} derive write traffic keys for application data": the secret and its key and IV.
  const auto s256 = hex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643");
  REQUIRE(ktls::derive_key_iv(EVP_sha256(), s256, Cipher::AES_128_GCM, {key, 16}, iv));
  CHECK(std::vector<uint8_t>(key, key + 16) == hex("9f02283b6c9c07efc26bb9f2ac92e356"));
  CHECK(std::vector<uint8_t>(iv, iv + sizeof(iv)) == hex("cf782b88dd83549aadf1e984"));

  // SHA-256 and SHA-384, every label prepare_tx() and a KeyUpdate use, against the reference encoding.
  std::vector<uint8_t> s384(EVP_MD_size(EVP_sha384()));
  for (size_t i = 0; i < s384.size(); ++i) {
    s384[i] = static_cast<uint8_t>(i);
  }
  for (auto [md, secret] : {
         std::pair{EVP_sha256(), std::span<const uint8_t>(s256)},
         std::pair{EVP_sha384(), std::span<const uint8_t>(s384)}
  }) {
    CAPTURE(EVP_MD_size(md));
    for (auto [label, len] : {
           std::pair{"key",         size_t{16}     },
           std::pair{"key",         size_t{32}     },
           std::pair{"iv",          ktls::IV_LEN   },
           std::pair{"traffic upd", EVP_MD_size(md)}
    }) {
      CAPTURE(label, len);
      std::vector<uint8_t> out(len);
      REQUIRE(ktls::hkdf_expand_label(md, secret, label, out));
      CHECK(out == reference_expand_label(md, secret, label, len));
    }
  }

  // HkdfLabel.label is opaque<7..255>: "tls13 " plus the label fills it exactly, then exceeds it.
  constexpr std::string_view prefix = "tls13 ";
  const std::string          longest(255 - prefix.size(), 'a');
  std::vector<uint8_t>       out(16);
  REQUIRE(ktls::hkdf_expand_label(EVP_sha256(), s256, longest, out));
  CHECK(out == reference_expand_label(EVP_sha256(), s256, longest, out.size()));
  CHECK_FALSE(ktls::hkdf_expand_label(EVP_sha256(), s256, longest + "a", out));

  // Wrong output sizes are refused.
  CHECK_FALSE(ktls::derive_key_iv(EVP_sha256(), s256, Cipher::AES_128_GCM, {key, 32}, iv));
  CHECK_FALSE(ktls::derive_key_iv(EVP_sha256(), s256, Cipher::AES_256_GCM, {key, 16}, iv));
  CHECK_FALSE(ktls::derive_key_iv(EVP_sha256(), s256, Cipher::AES_128_GCM, {key, 16}, {iv, 8}));
  CHECK_FALSE(ktls::derive_key_iv(EVP_sha256(), s256, Cipher::NONE, {key, 0}, iv));
}

namespace
{
struct Suite {
  const char *name;
  uint16_t    id;
  Cipher      cipher;
  size_t      ci_len;
  uint16_t    cipher_type;
};

constexpr Suite AES_128{"TLS_AES_128_GCM_SHA256", ktls::SUITE_AES_128_GCM_SHA256, Cipher::AES_128_GCM,
                        sizeof(ktls::CryptoInfoAesGcm128), ktls::CIPHER_AES_GCM_128};
constexpr Suite AES_256{"TLS_AES_256_GCM_SHA384", ktls::SUITE_AES_256_GCM_SHA384, Cipher::AES_256_GCM,
                        sizeof(ktls::CryptoInfoAesGcm256), ktls::CIPHER_AES_GCM_256};
constexpr Suite CHACHA{"TLS_CHACHA20_POLY1305_SHA256", ktls::SUITE_CHACHA20_POLY1305_SHA256, Cipher::CHACHA20_POLY1305,
                       sizeof(ktls::CryptoInfoChacha20Poly1305), ktls::CIPHER_CHACHA20_POLY1305};

// Whether server_ctx() can make BoringSSL negotiate @a id: without SSL_CTX_set1_tls13_ciphers, AES-128-GCM only with AES hardware.
bool
pinnable_id(uint16_t id)
{
  if (HAVE_SSL_CTX_SET1_TLS13_CIPHERS || id == ktls::SUITE_AES_256_GCM_SHA384) {
    return true;
  }
  return id == ktls::SUITE_AES_128_GCM_SHA256 && EVP_has_aes_hardware();
}

bool
pinnable(const Suite &suite)
{
  return pinnable_id(suite.id);
}

int g_tickets = 0;

int
count_ticket(SSL *, SSL_SESSION *)
{
  ++g_tickets;
  return 0;
}

bssl::UniquePtr<SSL_CTX>
server_ctx(uint16_t suite, uint16_t version = TLS1_3_VERSION)
{
  bssl::UniquePtr<EVP_PKEY> pkey(EVP_PKEY_new());
  // WPA3-192, used for AES-256, permits only ECDSA P-384 with SHA-384.
  const bool              p384 = suite == ktls::SUITE_AES_256_GCM_SHA384;
  bssl::UniquePtr<EC_KEY> ec(EC_KEY_new_by_curve_name(p384 ? NID_secp384r1 : NID_X9_62_prime256v1));
  REQUIRE(EC_KEY_generate_key(ec.get()));
  REQUIRE(EVP_PKEY_assign_EC_KEY(pkey.get(), ec.release()));
  bssl::UniquePtr<X509> cert(X509_new());
  X509_set_version(cert.get(), X509_VERSION_3);
  ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
  X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0);
  X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
  X509_NAME_add_entry_by_txt(X509_get_subject_name(cert.get()), "CN", MBSTRING_ASC, reinterpret_cast<const uint8_t *>("ktls"), -1,
                             -1, 0);
  X509_set_issuer_name(cert.get(), X509_get_subject_name(cert.get()));
  X509_set_pubkey(cert.get(), pkey.get());
  REQUIRE(X509_sign(cert.get(), pkey.get(), p384 ? EVP_sha384() : EVP_sha256()));

  bssl::UniquePtr<SSL_CTX> ctx(SSL_CTX_new(TLS_method()));
  SSL_CTX_set_min_proto_version(ctx.get(), version);
  SSL_CTX_set_max_proto_version(ctx.get(), version);
  REQUIRE(SSL_CTX_use_certificate(ctx.get(), cert.get()));
  REQUIRE(SSL_CTX_use_PrivateKey(ctx.get(), pkey.get()));
  if (!pinnable_id(suite)) {
    SKIP("BoringSSL picks ChaCha20-Poly1305 without AES hardware, and has no SSL_CTX_set1_tls13_ciphers to pin the suite");
  }
  // WPA3-192 allows only AES-256-GCM in TLS 1.3; the default picks AES-128-GCM where AES is in hardware.
  if (suite == ktls::SUITE_AES_256_GCM_SHA384) {
    REQUIRE(SSL_CTX_set_compliance_policy(ctx.get(), ssl_compliance_policy_wpa3_192_202304));
  }
#if HAVE_SSL_CTX_SET1_TLS13_CIPHERS
  if (suite != ktls::SUITE_AES_256_GCM_SHA384) {
    REQUIRE(SSL_CTX_set1_tls13_ciphers(ctx.get(), &suite, nullptr, 1));
  }
#endif
  return ctx;
}

bssl::UniquePtr<SSL_CTX>
client_ctx(uint16_t min_version = TLS1_3_VERSION)
{
  bssl::UniquePtr<SSL_CTX> ctx(SSL_CTX_new(TLS_method()));
  SSL_CTX_set_min_proto_version(ctx.get(), min_version);
  return ctx;
}

// A client and server joined by a BIO pair, handshaken.
struct Pair {
  bssl::UniquePtr<SSL> server;
  bssl::UniquePtr<SSL> client;
  BIO                 *sbio = nullptr;
  BIO                 *cbio = nullptr;

  Pair(SSL_CTX *sctx, SSL_CTX *cctx) : server(SSL_new(sctx)), client(SSL_new(cctx))
  {
    REQUIRE(BIO_new_bio_pair(&cbio, 0, &sbio, 0));
    SSL_set_bio(client.get(), cbio, cbio);
    SSL_set_bio(server.get(), sbio, sbio);
    SSL_set_connect_state(client.get());
    SSL_set_accept_state(server.get());
    for (int i = 0; i < 20 && (SSL_in_init(client.get()) || SSL_in_init(server.get())); ++i) {
      SSL_do_handshake(client.get());
      SSL_do_handshake(server.get());
    }
    REQUIRE_FALSE(SSL_in_init(server.get()));
    REQUIRE_FALSE(SSL_in_init(client.get()));
  }
};

enum class Fault { NONE, KEY_BYTE, SALT_IV_SWAPPED };

// Seal @a plain as one TLS 1.3 application data record, as the kernel would from @a ci, or with @a fault in its parameters.
std::vector<uint8_t>
seal_record(const ktls::CryptoInfo &ci, std::string_view plain, uint64_t seq, Fault fault = Fault::NONE)
{
  const bool           aes256 = ci.info.cipher_type == ktls::CIPHER_AES_GCM_256;
  const bool           chacha = ci.info.cipher_type == ktls::CIPHER_CHACHA20_POLY1305;
  const EVP_AEAD      *aead   = chacha ? EVP_aead_chacha20_poly1305() : aes256 ? EVP_aead_aes_256_gcm() : EVP_aead_aes_128_gcm();
  std::vector<uint8_t> key(EVP_AEAD_key_length(aead));
  std::memcpy(key.data(), chacha ? ci.chacha.key : aes256 ? ci.aes256.key : ci.aes128.key, key.size());
  if (fault == Fault::KEY_BYTE) {
    key[0] ^= 1;
  }
  uint8_t nonce[ktls::IV_LEN];
  static_assert(sizeof(nonce) == sizeof(ci.chacha.iv) && sizeof(nonce) == sizeof(ci.aes128.salt) + sizeof(ci.aes128.iv));
  if (chacha) {
    // The kernel's ChaCha20 layout: the whole IV, no salt.
    std::memcpy(nonce, ci.chacha.iv, sizeof(nonce));
  } else {
    const uint8_t   *salt = aes256 ? ci.aes256.salt : ci.aes128.salt;
    const uint8_t   *iv   = aes256 ? ci.aes256.iv : ci.aes128.iv;
    constexpr size_t SALT = sizeof(ci.aes128.salt), IV = sizeof(ci.aes128.iv);
    if (fault == Fault::SALT_IV_SWAPPED) {
      std::memcpy(nonce, iv, IV);
      std::memcpy(nonce + IV, salt, SALT);
    } else {
      std::memcpy(nonce, salt, SALT);
      std::memcpy(nonce + SALT, iv, IV);
    }
  }
  // RFC 8446 section 5.3: the 64-bit sequence number, big-endian, XORed into the right of the IV.
  for (size_t i = sizeof(nonce); i-- > sizeof(nonce) - sizeof(seq); seq >>= 8) {
    nonce[i] ^= static_cast<uint8_t>(seq);
  }
  // TLSInnerPlaintext: the content, then its real type; the record says application data, version 0x0303.
  std::vector<uint8_t> inner(plain.begin(), plain.end());
  inner.push_back(SSL3_RT_APPLICATION_DATA);
  const size_t         len = inner.size() + EVP_AEAD_max_overhead(aead);
  std::vector<uint8_t> rec = {SSL3_RT_APPLICATION_DATA, TLS1_2_VERSION >> 8, TLS1_2_VERSION & 0xff, static_cast<uint8_t>(len >> 8),
                              static_cast<uint8_t>(len)};
  REQUIRE(rec.size() == SSL3_RT_HEADER_LENGTH);
  rec.resize(SSL3_RT_HEADER_LENGTH + len);
  bssl::ScopedEVP_AEAD_CTX ctx;
  REQUIRE(EVP_AEAD_CTX_init(ctx.get(), aead, key.data(), key.size(), EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr));
  size_t out_len = 0;
  REQUIRE(EVP_AEAD_CTX_seal(ctx.get(), rec.data() + SSL3_RT_HEADER_LENGTH, &out_len, len, nonce, sizeof(nonce), inner.data(),
                            inner.size(), rec.data(), SSL3_RT_HEADER_LENGTH));
  REQUIRE(out_len == len);
  return rec;
}

// Put @a rec on the wire towards the client, as the kernel would.
void
deliver(BIO *sbio, const std::vector<uint8_t> &rec)
{
  REQUIRE(BIO_write(sbio, rec.data(), static_cast<int>(rec.size())) == static_cast<int>(rec.size()));
}

// One SSL_read at the client; empty on failure.
std::string
client_read(SSL *client)
{
  char buf[64];
  int  n = SSL_read(client, buf, sizeof(buf));
  return n > 0 ? std::string(buf, n) : std::string();
}

// The client reads all the server has sent, which must hold no application data, such as tickets or a KeyUpdate.
void
drain(SSL *client)
{
  char buf[16];
  int  n = SSL_read(client, buf, sizeof(buf));
  REQUIRE(n < 0);
  REQUIRE(SSL_get_error(client, n) == SSL_ERROR_WANT_READ);
}

std::vector<uint8_t>
write_secret(const SSL *ssl)
{
  bssl::Span<const uint8_t> rd, wr;
  REQUIRE(bssl::SSL_get_traffic_secrets(ssl, &rd, &wr));
  return {wr.begin(), wr.end()};
}
} // namespace

TEST_CASE("kTLS TX preparation: ChaCha20-Poly1305 can be negotiated", "[ktls]")
{
  // The suite generators leave ChaCha20-Poly1305 out without this.
  if (!HAVE_SSL_CTX_SET1_TLS13_CIPHERS) {
    SKIP("needs SSL_CTX_set1_tls13_ciphers to pin ChaCha20-Poly1305");
  }
  auto sctx = server_ctx(CHACHA.id);
  auto cctx = client_ctx();
  Pair p(sctx.get(), cctx.get());
  CHECK(SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(p.server.get())) == CHACHA.id);
}

TEST_CASE("kTLS TX preparation against BoringSSL", "[ktls]")
{
  const Suite suite = GENERATE(filter(pinnable, values({AES_128, AES_256, CHACHA})));
  CAPTURE(suite.name);
  g_tickets = 0;

  auto sctx = server_ctx(suite.id);
  auto cctx = client_ctx();
  SSL_CTX_set_session_cache_mode(cctx.get(), SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(cctx.get(), count_ticket);
  Pair p(sctx.get(), cctx.get());
  REQUIRE(SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(p.server.get())) == suite.id);

  // Flush tickets, snapshot, derive.
  ktls::PreparedTx tx;
  REQUIRE(ktls::prepare_tx(p.server.get(), tx) == ktls::Prepare::OK);
  CHECK(tx.cipher == suite.cipher);
  CHECK(tx.ci_len == suite.ci_len);
  CHECK(tx.ci.info.version == ktls::TLS_1_3_VERSION_NUMBER);
  CHECK(tx.ci.info.cipher_type == suite.cipher_type);

  // The flush delivered the tickets: the client takes them and expects the kernel's first record next.
  drain(p.client.get());
  CHECK(g_tickets > 0);
  CHECK(SSL_get_read_sequence(p.client.get()) == tx.seq);

  // Act as the kernel: seal records with the derived parameters from the snapshot sequence number on.
  deliver(p.sbio, seal_record(tx.ci, "hello kTLS", tx.seq));
  CHECK(client_read(p.client.get()) == "hello kTLS");
  deliver(p.sbio, seal_record(tx.ci, "again", tx.seq + 1));
  CHECK(client_read(p.client.get()) == "again");
}

TEST_CASE("kTLS TX preparation: wrong parameters are rejected", "[ktls]")
{
  // Each fault must break decryption, so the positive cases cannot pass by accident.
  const auto [fault_name, fault, seq_offset] = GENERATE(table<const char *, Fault, uint64_t>({
    {"next sequence number", Fault::NONE,            1},
    {"one key bit flipped",  Fault::KEY_BYTE,        0},
    {"salt and IV swapped",  Fault::SALT_IV_SWAPPED, 0}
  }));
  // ChaCha20-Poly1305 has no salt.
  const Suite suite = GENERATE_COPY(filter(
    [fault](const Suite &s) { return pinnable(s) && (fault != Fault::SALT_IV_SWAPPED || s.cipher != Cipher::CHACHA20_POLY1305); },
    values({AES_128, AES_256, CHACHA})));
  CAPTURE(suite.name, fault_name);

  auto             sctx = server_ctx(suite.id);
  auto             cctx = client_ctx();
  Pair             p(sctx.get(), cctx.get());
  ktls::PreparedTx tx;
  REQUIRE(ktls::prepare_tx(p.server.get(), tx) == ktls::Prepare::OK);
  drain(p.client.get());

  deliver(p.sbio, seal_record(tx.ci, "wrong", tx.seq + seq_offset, fault));
  char buf[16];
  int  n = SSL_read(p.client.get(), buf, sizeof(buf));
  CHECK(n <= 0);
  CHECK(SSL_get_error(p.client.get(), n) == SSL_ERROR_SSL);
  ERR_clear_error();
}

TEST_CASE("kTLS TX preparation after KeyUpdate", "[ktls]")
{
  // One suite per handshake hash.
  const Suite suite = GENERATE(AES_128, AES_256);
  CAPTURE(suite.name);
  auto sctx = server_ctx(suite.id);
  auto cctx = client_ctx();
  Pair p(sctx.get(), cctx.get());
  // Tickets out of the way first, so only the KeyUpdate is pending below.
  REQUIRE(SSL_write(p.server.get(), "", 0) == 0);
  drain(p.client.get());

  const EVP_MD              *md         = SSL_CIPHER_get_handshake_digest(SSL_get_current_cipher(p.server.get()));
  const std::vector<uint8_t> old_secret = write_secret(p.server.get());
  std::vector<uint8_t>       next_secret(old_secret.size());
  REQUIRE(ktls::hkdf_expand_label(md, old_secret, "traffic upd", next_secret));

  SECTION("the server's own KeyUpdate")
  {
    REQUIRE(SSL_key_update(p.server.get(), SSL_KEY_UPDATE_NOT_REQUESTED));
  }
  SECTION("the server's answer to the client's update_requested")
  {
    REQUIRE(SSL_key_update(p.client.get(), SSL_KEY_UPDATE_REQUESTED));
    REQUIRE(SSL_write(p.client.get(), "", 0) == 0);
    char buf[16];
    int  n = SSL_read(p.server.get(), buf, sizeof(buf));
    REQUIRE(n < 0);
    REQUIRE(SSL_get_error(p.server.get(), n) == SSL_ERROR_WANT_READ);
  }

  // BoringSSL rotated its write secret with "traffic upd": the derivation agrees with it.
  CHECK(write_secret(p.server.get()) == next_secret);

  ktls::PreparedTx tx;
  REQUIRE(ktls::prepare_tx(p.server.get(), tx) == ktls::Prepare::OK);
  // RFC 8446 section 5.3: the sequence number restarts at 0 with each key.
  CHECK(tx.seq == 0);
  uint8_t key[32], iv[ktls::IV_LEN];
  REQUIRE(ktls::derive_key_iv(md, next_secret, suite.cipher, {key, ktls::key_len(suite.cipher)}, iv));
  ktls::CryptoInfo expected;
  REQUIRE(ktls::build_crypto_info(suite.cipher, {key, ktls::key_len(suite.cipher)}, iv, tx.seq, expected) == tx.ci_len);
  CHECK(std::memcmp(&expected, &tx.ci, tx.ci_len) == 0);

  // The flush delivered the KeyUpdate before the kernel's first record under the new key.
  drain(p.client.get());
  CHECK(SSL_get_read_sequence(p.client.get()) == tx.seq);
  deliver(p.sbio, seal_record(tx.ci, "after update", tx.seq));
  CHECK(client_read(p.client.get()) == "after update");
}

namespace
{
bssl::UniquePtr<SSL_SESSION> g_session;

int
keep_session(SSL *, SSL_SESSION *session)
{
  g_session.reset(session);
  return 1;
}
} // namespace

TEST_CASE("kTLS TX preparation: resumption and a request behind the client's Finished", "[ktls]")
{
  auto sctx = server_ctx(ktls::SUITE_AES_128_GCM_SHA256);
  auto cctx = client_ctx();
  SSL_CTX_set_session_cache_mode(cctx.get(), SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
  SSL_CTX_sess_set_new_cb(cctx.get(), keep_session);
  g_session.reset();

  for (const bool resume : {false, true}) {
    CAPTURE(resume);
    bssl::UniquePtr<SSL> server(SSL_new(sctx.get()));
    bssl::UniquePtr<SSL> client(SSL_new(cctx.get()));
    BIO                 *cbio = nullptr, *sbio = nullptr;
    REQUIRE(BIO_new_bio_pair(&cbio, 0, &sbio, 0));
    SSL_set_bio(client.get(), cbio, cbio);
    SSL_set_bio(server.get(), sbio, sbio);
    SSL_set_connect_state(client.get());
    SSL_set_accept_state(server.get());
    if (resume) {
      REQUIRE(g_session != nullptr);
      REQUIRE(SSL_set_session(client.get(), g_session.get()));
      g_session.reset();
    }

    // The client finishes first and writes its request behind its Finished before the server reads either.
    for (int i = 0; i < 20 && SSL_in_init(client.get()); ++i) {
      SSL_do_handshake(client.get());
      if (SSL_in_init(client.get())) {
        SSL_do_handshake(server.get());
      }
    }
    REQUIRE_FALSE(SSL_in_init(client.get()));
    REQUIRE(SSL_in_init(server.get()));
    static constexpr std::string_view request = "GET / HTTP/1.1\r\n\r\n";
    REQUIRE(SSL_write(client.get(), request.data(), request.size()) == static_cast<int>(request.size()));
    REQUIRE(SSL_do_handshake(server.get()) == 1);
    CHECK(SSL_session_reused(server.get()) == (resume ? 1 : 0));

    ktls::PreparedTx tx;
    REQUIRE(ktls::prepare_tx(server.get(), tx) == ktls::Prepare::OK);

    // RX stays in BoringSSL, so the request is still read.
    char buf[64];
    int  n = SSL_read(server.get(), buf, sizeof(buf));
    CHECK(std::string_view(buf, n > 0 ? n : 0) == request);

    // A ticket for the next round arrived, ahead of the kernel's first record.
    drain(client.get());
    CHECK(g_session != nullptr);
    CHECK(SSL_get_read_sequence(client.get()) == tx.seq);
    deliver(sbio, seal_record(tx.ci, "response", tx.seq));
    CHECK(client_read(client.get()) == "response");
  }
  g_session.reset();
}

TEST_CASE("kTLS TX preparation: pending writes and TLS 1.2", "[ktls]")
{
  auto cctx = client_ctx(TLS1_2_VERSION);

  SECTION("WANT_WRITE while the tickets cannot be written, then OK")
  {
    auto sctx = server_ctx(ktls::SUITE_AES_128_GCM_SHA256);
    Pair p(sctx.get(), cctx.get());
    // Fill the server-to-client direction, so the ticket flush blocks.
    char   junk[4096] = {};
    size_t filled     = 0;
    for (int n; (n = BIO_write(p.sbio, junk, sizeof(junk))) > 0;) {
      filled += n;
    }
    REQUIRE(filled > 0);
    ktls::PreparedTx tx;
    CHECK(ktls::prepare_tx(p.server.get(), tx) == ktls::Prepare::WANT_WRITE);
    CHECK(tx.ci_len == 0);

    // Drain only the filler; the retry then flushes the tickets and prepares as usual.
    for (int n; filled > 0 && (n = BIO_read(p.cbio, junk, filled < sizeof(junk) ? filled : sizeof(junk))) > 0;) {
      filled -= n;
    }
    REQUIRE(filled == 0);
    REQUIRE(ktls::prepare_tx(p.server.get(), tx) == ktls::Prepare::OK);
    drain(p.client.get());
    CHECK(SSL_get_read_sequence(p.client.get()) == tx.seq);
    deliver(p.sbio, seal_record(tx.ci, "after retry", tx.seq));
    CHECK(client_read(p.client.get()) == "after retry");
  }

  SECTION("a partial SSL_write outstanding fails, never OK")
  {
    auto sctx = server_ctx(ktls::SUITE_AES_128_GCM_SHA256);
    Pair p(sctx.get(), cctx.get());
    // More than the BIO pair holds, so the write stops part way.
    const std::vector<char> big(4 * SSL3_RT_MAX_PLAIN_LENGTH, 'x');
    const int               n = SSL_write(p.server.get(), big.data(), static_cast<int>(big.size()));
    REQUIRE(n < 0);
    REQUIRE(SSL_get_error(p.server.get(), n) == SSL_ERROR_WANT_WRITE);
    ktls::PreparedTx tx;
    CHECK(ktls::prepare_tx(p.server.get(), tx) == ktls::Prepare::FAILED);
    CHECK(tx.ci_len == 0);
    // The refusal leaves nothing on the error queue.
    CHECK(ERR_peek_error() == 0);
  }

  SECTION("TLS 1.2 has no TLS 1.3 traffic secret")
  {
    auto sctx = server_ctx(ktls::SUITE_AES_128_GCM_SHA256, TLS1_2_VERSION);
    Pair p(sctx.get(), cctx.get());
    REQUIRE(SSL_version(p.server.get()) == TLS1_2_VERSION);
    ktls::PreparedTx tx;
    CHECK(ktls::prepare_tx(p.server.get(), tx) == ktls::Prepare::FAILED);
    CHECK(tx.ci_len == 0);
  }
}

TEST_CASE("kTLS sink BIO", "[ktls]")
{
  uint64_t seen = 0;
  BIO     *sink = ktls::new_sink_bio(&seen);
  REQUIRE(sink != nullptr);
  CHECK(BIO_write(sink, "alert", 5) == 5);
  CHECK(BIO_write(sink, "x", 1) == 1);
  CHECK(seen == 6);
  char c;
  CHECK(BIO_read(sink, &c, 1) == -1);
  CHECK(BIO_flush(sink) == 1);
  BIO_free(sink);
}

TEST_CASE("kTLS msg callback", "[ktls]")
{
  using Counter           = ts::Metrics::Counter::AtomicType;
  const ktls::Stats saved = ktls::stats;
  Counter           updates, requested;
  ktls::stats.peer_key_update           = &updates;
  ktls::stats.peer_key_update_requested = &requested;

  // KeyUpdate: type, a 3-byte length of 1, then request_update.
  const uint8_t   not_requested[]  = {SSL3_MT_KEY_UPDATE, 0, 0, 1, SSL_KEY_UPDATE_NOT_REQUESTED};
  const uint8_t   update_request[] = {SSL3_MT_KEY_UPDATE, 0, 0, 1, SSL_KEY_UPDATE_REQUESTED};
  const uint8_t   alert[]          = {SSL3_AL_FATAL, SSL_AD_DECODE_ERROR};
  ktls::ConnState st;
  ktls::note_message(st, 0, SSL3_RT_HANDSHAKE, not_requested);
  CHECK(updates.load() == 1);
  CHECK(requested.load() == 0);
  ktls::note_message(st, 0, SSL3_RT_HANDSHAKE, update_request);
  CHECK(updates.load() == 2);
  CHECK(requested.load() == 1);
  // A truncated KeyUpdate, and the peer's own alert, are not counted and force nothing.
  ktls::note_message(st, 0, SSL3_RT_HANDSHAKE, std::span<const uint8_t>(update_request).first(4));
  ktls::note_message(st, 0, SSL3_RT_ALERT, alert);
  CHECK(updates.load() == 2);
  CHECK_FALSE(st.explained);
  // Any handshake or alert BoringSSL writes is explained.
  ktls::note_message(st, 1, SSL3_RT_ALERT, alert);
  CHECK(st.explained);
  ktls::ConnState hs;
  ktls::note_message(hs, 1, SSL3_RT_HANDSHAKE, not_requested);
  CHECK(hs.explained);
  ktls::stats = saved;
}

TEST_CASE("kTLS commit: BoringSSL sends nothing more after the switch", "[ktls]")
{
  using Counter           = ts::Metrics::Counter::AtomicType;
  const ktls::Stats saved = ktls::stats;
  Counter           forced, unexpected, updates, requested;
  ktls::stats.close_forced                = &forced;
  ktls::stats.close_unexpected_bssl_write = &unexpected;
  ktls::stats.peer_key_update             = &updates;
  ktls::stats.peer_key_update_requested   = &requested;

  auto             sctx = server_ctx(ktls::SUITE_AES_128_GCM_SHA256);
  auto             cctx = client_ctx();
  Pair             p(sctx.get(), cctx.get());
  ktls::PreparedTx tx;
  REQUIRE(ktls::prepare_tx(p.server.get(), tx) == ktls::Prepare::OK);
  drain(p.client.get());
  ktls::ConnState st;
  BIO            *sink = ktls::new_sink_bio(&st.sink_seen);
  REQUIRE(sink != nullptr);
  ktls::commit_tx(p.server.get(), sink, st);
  CHECK(st.state == ktls::ConnState::State::TX);

  SECTION("a peer KeyUpdate that requests an update forces a close")
  {
    REQUIRE(SSL_key_update(p.client.get(), SSL_KEY_UPDATE_REQUESTED));
    REQUIRE(SSL_write(p.client.get(), "", 0) == 0);
    char buf[16];
    SSL_read(p.server.get(), buf, sizeof(buf));
    ktls::reconcile(st);
    // BoringSSL queued its KeyUpdate response; the msg callback saw it before any flush.
    CHECK(requested.load() == 1);
    CHECK(st.explained);
    CHECK(st.must_close);
    CHECK(forced.load() == 1);
  }
  SECTION("one that does not is only counted")
  {
    REQUIRE(SSL_key_update(p.client.get(), SSL_KEY_UPDATE_NOT_REQUESTED));
    REQUIRE(SSL_write(p.client.get(), "", 0) == 0);
    char buf[16];
    SSL_read(p.server.get(), buf, sizeof(buf));
    ktls::reconcile(st);
    CHECK(updates.load() == 1);
    CHECK(requested.load() == 0);
    CHECK_FALSE(st.must_close);
    CHECK(st.sink_seen == 0);
  }
  SECTION("shutdown is quiet")
  {
    SSL_shutdown(p.server.get());
    ktls::reconcile(st);
    CHECK(st.sink_seen == 0);
    CHECK_FALSE(st.must_close);
  }
  // Nothing reached the client's side of the wire.
  CHECK(BIO_ctrl_pending(p.cbio) == 0);
  CHECK(unexpected.load() == 0);
  ERR_clear_error();
  ktls::stats = saved;
}

#if TS_HAS_ATS_KTLS
#include "ZeroKeyTLS.h"
#include "../P_SSLConfig.h"

#include <cerrno>

TEST_CASE("kTLS deferred switch is dropped once kTLS is disabled", "[ktls]")
{
  using Counter           = ts::Metrics::Counter::AtomicType;
  const ktls::Stats saved = ktls::stats;
  Counter           counted;
  for (auto field : {&ktls::Stats::fallback_flush, &ktls::Stats::fallback_ulp_unavailable, &ktls::Stats::switch_deferred,
                     &ktls::Stats::tx_switched}) {
    ktls::stats.*field = &counted;
  }

  auto            sctx = server_ctx(ktls::SUITE_AES_128_GCM_SHA256);
  auto            cctx = client_ctx();
  Pair            p(sctx.get(), cctx.get());
  ktls::ConnState st;
  st.state          = ktls::ConnState::State::PENDING_FLUSH;
  st.flush_attempts = 1;
  ktls::SwitchInput in;
  in.inbound = true;

  const auto           policy = SSLConfigParams::ktls_policy.exchange(ktls::Policy{ktls::Mode::ATS, false});
  const ktls::Switched s      = ktls::try_enable_tx(p.server.get(), -1, in, st);
  SSLConfigParams::ktls_policy.store(policy);
  ktls::stats = saved;

  CHECK_FALSE(s.on);
  CHECK(st.state == ktls::ConnState::State::OFF);
  CHECK(counted.load() == 0);
  // Nothing was flushed or swapped: BoringSSL keeps its BIO.
  CHECK(SSL_get_wbio(p.server.get()) == p.sbio);
}

TEST_CASE("kTLS sni.yaml ktls decides before proxy.config.ssl.ktls.enabled", "[ktls]")
{
  using Counter           = ts::Metrics::Counter::AtomicType;
  const ktls::Stats saved = ktls::stats;
  Counter           sni_disabled, attempts;
  ktls::stats.sni_disabled = &sni_disabled;
  for (auto field : {&ktls::Stats::fallback_version, &ktls::Stats::fallback_cipher, &ktls::Stats::fallback_early_data,
                     &ktls::Stats::fallback_record_size, &ktls::Stats::fallback_tunnel, &ktls::Stats::fallback_ulp_unavailable,
                     &ktls::Stats::fallback_not_connected, &ktls::Stats::fallback_ulp_error, &ktls::Stats::fallback_tx_error,
                     &ktls::Stats::fallback_flush, &ktls::Stats::switch_deferred, &ktls::Stats::tx_switched}) {
    ktls::stats.*field = &attempts;
  }
  const ktls::Policy saved_policy = SSLConfigParams::ktls_policy.load();

  auto              sctx = server_ctx(ktls::SUITE_AES_128_GCM_SHA256);
  auto              cctx = client_ctx();
  Pair              p(sctx.get(), cctx.get());
  ktls::ConnState   st;
  ktls::SwitchInput in;
  in.inbound = true;
  // Ineligible before anything touches the socket: a switch attempt ends in a fallback.
  in.tunnel = true;

  SECTION("false skips the switch with the record at 1, counted in sni_disabled alone")
  {
    SSLConfigParams::ktls_policy.store(ktls::Policy{ktls::Mode::ATS, true});
    in.sni = false;
    CHECK_FALSE(ktls::try_enable_tx(p.server.get(), -1, in, st).on);
    CHECK(sni_disabled.load() == 1);
    CHECK(attempts.load() == 0);
  }
  SECTION("true tries the switch with the record at 0")
  {
    SSLConfigParams::ktls_policy.store(ktls::Policy{ktls::Mode::ATS, false});
    in.sni = true;
    CHECK_FALSE(ktls::try_enable_tx(p.server.get(), -1, in, st).on);
    CHECK(sni_disabled.load() == 0);
    CHECK(attempts.load() == 1);
  }
  SECTION("Unset follows the record at 0: nothing tried, nothing counted")
  {
    SSLConfigParams::ktls_policy.store(ktls::Policy{ktls::Mode::ATS, false});
    CHECK_FALSE(ktls::try_enable_tx(p.server.get(), -1, in, st).on);
    CHECK(sni_disabled.load() == 0);
    CHECK(attempts.load() == 0);
  }
  CHECK(st.state == ktls::ConnState::State::OFF);
  CHECK(SSL_get_wbio(p.server.get()) == p.sbio);
  SSLConfigParams::ktls_policy.store(saved_policy);
  ktls::stats = saved;
}

TEST_CASE("kTLS close_notify: an alert record after the data, retried once TCP has room", "[ktls]")
{
  // MSG_MORE leaves the last record open: the alert must close it first, not go out inside it as data.
  const int more = GENERATE(0, MSG_MORE);
  CAPTURE(more);
  using Counter           = ts::Metrics::Counter::AtomicType;
  const ktls::Stats saved = ktls::stats;
  Counter           sent_count, eagain, with_queue;
  ktls::stats.close_notify_sent   = &sent_count;
  ktls::stats.close_notify_eagain = &eagain;
  ktls::stats.close_with_queue    = &with_queue;

  // A receive window far below the send buffer, so a full socket holds bytes TCP has not sent.
  LoopbackPair pair(false);
  int          rcvbuf = 2048, sndbuf = 65536;
  REQUIRE(setsockopt(pair.listener, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) == 0);
  REQUIRE(setsockopt(pair.client, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) == 0);
  REQUIRE(connect(pair.client, reinterpret_cast<sockaddr *>(&pair.addr), sizeof(pair.addr)) == 0);
  pair.accept_server();
  if (!zero_key::enable_tx(pair.client)) {
    ktls::stats = saved;
    SKIP("no kernel TLS ULP; load the tls module");
  }

  // Records until the socket refuses more.
  std::string sent;
  std::string chunk(ktls::MAX_RECORD_PAYLOAD, '\0');
  for (ssize_t n; (n = send(pair.client, chunk.data(), chunk.size(), MSG_DONTWAIT | MSG_NOSIGNAL | more)) != -1;) {
    sent.append(chunk.data(), n);
    chunk.assign(chunk.size(), static_cast<char>('a' + sent.size() / chunk.size() % 26));
  }
  REQUIRE((errno == EAGAIN || errno == EWOULDBLOCK));
  REQUIRE_FALSE(sent.empty());

  ktls::ConnState st;
  st.state = ktls::ConnState::State::TX;
  ktls::send_close_notify(pair.client, st);
  CHECK(st.notify_pending);
  CHECK_FALSE(st.notify_sent);
  CHECK(eagain.load() == 1);
  CHECK(with_queue.load() == 1);
  CHECK(ktls::writes_refused(st));
  // Attempted once: a second call sends and counts nothing.
  ktls::send_close_notify(pair.client, st);
  CHECK(eagain.load() == 1);
  CHECK(with_queue.load() == 1);
  CHECK(sent_count.load() == 0);

  // Retried as the reader makes room.
  std::vector<uint8_t> wire;
  ktls::Control        c = ktls::Control::WOULD_BLOCK;
  for (int i = 0; i < 1000 && c == ktls::Control::WOULD_BLOCK; ++i) {
    zero_key::read_into(pair.server, wire, 1);
    c = ktls::send_close_notify_record(pair.client);
  }
  REQUIRE(c == ktls::Control::OK);
  zero_key::read_into(pair.server, wire, 100);

  const auto records = zero_key::open_records(wire);
  REQUIRE(records.size() >= 2);
  std::string data;
  for (size_t i = 0; i + 1 < records.size(); ++i) {
    REQUIRE(records[i].has_value());
    CHECK(records[i]->type == SSL3_RT_APPLICATION_DATA);
    data += records[i]->plain;
  }
  CHECK(data == sent);
  // The alert is a record of its own, last.
  REQUIRE(records.back().has_value());
  CHECK(records.back()->type == ktls::RECORD_TYPE_ALERT);
  CHECK(records.back()->plain == std::string(std::begin(ktls::CLOSE_NOTIFY_ALERT), std::end(ktls::CLOSE_NOTIFY_ALERT)));
  ktls::stats = saved;
}
#endif
