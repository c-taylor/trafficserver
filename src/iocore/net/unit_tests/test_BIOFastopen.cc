/** @file

  Catch based unit tests for the ATS socket BIO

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

#include "../BIO_fastopen.h"

#include <openssl/ssl.h>

#if defined(__linux__) && defined(SSL_OP_ENABLE_KTLS) && !defined(OPENSSL_NO_KTLS)
#define TEST_LIBRARY_KTLS 1
#include "LoopbackPair.h"

#include <fcntl.h>
#include <linux/tls.h>
#include <memory>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <poll.h>
#include <string_view>
#endif

#ifdef SSL_OP_ENABLE_KTLS
TEST_CASE("BIO_fastopen_new_for_ssl clears SSL_OP_ENABLE_KTLS", "[bio_fastopen]")
{
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  REQUIRE(ctx != nullptr);
  // As an OpenSSL system config with Options = KTLS does.
  SSL_CTX_set_options(ctx, SSL_OP_ENABLE_KTLS);
  SSL *ssl = SSL_new(ctx);
  REQUIRE(ssl != nullptr);
  REQUIRE((SSL_get_options(ssl) & SSL_OP_ENABLE_KTLS) != 0);

  SECTION("The ATS socket BIO clears it")
  {
    BIO *bio = BIO_fastopen_new_for_ssl(ssl, -1);
    REQUIRE(bio != nullptr);
    SSL_set_bio(ssl, bio, bio);
    CHECK((SSL_get_options(ssl) & SSL_OP_ENABLE_KTLS) == 0);
  }
  SECTION("A fastopen BIO made without the factory keeps it, as a control")
  {
    BIO *bio = BIO_new(const_cast<BIO_METHOD *>(BIO_s_fastopen()));
    REQUIRE(bio != nullptr);
    BIO_set_fd(bio, -1, BIO_NOCLOSE);
    SSL_set_bio(ssl, bio, bio);
    CHECK((SSL_get_options(ssl) & SSL_OP_ENABLE_KTLS) != 0);
  }

  SSL_free(ssl);
  SSL_CTX_free(ctx);
}
#endif

#ifdef TEST_LIBRARY_KTLS
namespace
{
constexpr int  IO_TIMEOUT_MS   = 5000;
constexpr long CERT_LIFETIME_S = 24 * 60 * 60;

constexpr std::string_view CLIENT_DATA{"client to server"};
constexpr std::string_view SERVER_DATA{"server to client"};

using SSLCtxPtr = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;

// Whether the kernel holds TLS keys on fd for direction, TLS_TX or TLS_RX.
bool
kernel_tls_engaged(int fd, int direction)
{
  tls_crypto_info info{};
  socklen_t       len = sizeof(info);
  return getsockopt(fd, SOL_TLS, direction, &info, &len) == 0;
}

// Self-signed P-256 server with kTLS off, even under a system config that sets it, so only the client is under test.
SSLCtxPtr
make_server_ctx()
{
  EVP_PKEY *pkey = EVP_EC_gen("P-256");
  REQUIRE(pkey != nullptr);
  X509 *x509 = X509_new();
  REQUIRE(x509 != nullptr);
  ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
  X509_gmtime_adj(X509_getm_notBefore(x509), 0);
  X509_gmtime_adj(X509_getm_notAfter(x509), CERT_LIFETIME_S);
  REQUIRE(X509_set_pubkey(x509, pkey) == 1);
  X509_NAME *name = X509_get_subject_name(x509);
  REQUIRE(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("localhost"), -1, -1, 0) ==
          1);
  REQUIRE(X509_set_issuer_name(x509, name) == 1);
  REQUIRE(X509_sign(x509, pkey, EVP_sha256()) > 0);

  SSLCtxPtr ctx{SSL_CTX_new(TLS_server_method()), &SSL_CTX_free};
  REQUIRE(ctx != nullptr);
  SSL_CTX_clear_options(ctx.get(), SSL_OP_ENABLE_KTLS);
  REQUIRE(SSL_CTX_use_certificate(ctx.get(), x509) == 1);
  REQUIRE(SSL_CTX_use_PrivateKey(ctx.get(), pkey) == 1);
  X509_free(x509);
  EVP_PKEY_free(pkey);
  return ctx;
}

void
set_nonblocking(int fd)
{
  int flags = fcntl(fd, F_GETFL);
  REQUIRE(flags >= 0);
  REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
}

// Waits for fd to be ready for the I/O that ret, from an SSL call on ssl, wants; false if it wants none.
bool
wait_for_io(SSL *ssl, int fd, int ret)
{
  short events = 0;
  switch (SSL_get_error(ssl, ret)) {
  case SSL_ERROR_WANT_READ:
    events = POLLIN;
    break;
  case SSL_ERROR_WANT_WRITE:
    events = POLLOUT;
    break;
  default:
    return false;
  }
  pollfd p{fd, events, 0};
  REQUIRE(poll(&p, 1, IO_TIMEOUT_MS) == 1);
  return true;
}

// Retries op while it wants I/O; returns its last result.
template <typename Op>
int
complete(SSL *ssl, int fd, Op op)
{
  int ret;
  do {
    ret = op();
  } while (ret <= 0 && wait_for_io(ssl, fd, ret));
  return ret;
}

// A non-blocking loopback TLS connection: the server on the library socket BIO, the client's BIO left to the test.
struct TLSLoopback {
  LoopbackPair pair;
  SSL         *server = nullptr;
  SSL         *client = nullptr;

  TLSLoopback(SSL_CTX *server_ctx, SSL_CTX *client_ctx)
  {
    set_nonblocking(pair.client);
    set_nonblocking(pair.server);
    server = SSL_new(server_ctx);
    REQUIRE(server != nullptr);
    REQUIRE(SSL_set_fd(server, pair.server) == 1);
    client = SSL_new(client_ctx);
    REQUIRE(client != nullptr);
  }

  ~TLSLoopback()
  {
    SSL_free(client);
    SSL_free(server);
  }

  TLSLoopback(const TLSLoopback &)            = delete;
  TLSLoopback &operator=(const TLSLoopback &) = delete;

  void
  handshake()
  {
    int c = SSL_connect(client);
    int s = 0;
    REQUIRE((c == 1 || SSL_get_error(client, c) == SSL_ERROR_WANT_READ));
    while (c != 1 || s != 1) {
      pollfd fds[] = {
        {c == 1 ? -1 : pair.client, POLLIN, 0},
        {s == 1 ? -1 : pair.server, POLLIN, 0},
      };
      REQUIRE(poll(fds, 2, IO_TIMEOUT_MS) > 0);
      if (fds[0].revents != 0) {
        c = SSL_connect(client);
        REQUIRE((c == 1 || SSL_get_error(client, c) == SSL_ERROR_WANT_READ));
      }
      if (fds[1].revents != 0) {
        s = SSL_accept(server);
        REQUIRE((s == 1 || SSL_get_error(server, s) == SSL_ERROR_WANT_READ));
      }
    }
  }

  // Application data both ways, then the client's close_notify alert.
  void
  check_round_trip_and_close()
  {
    char buf[CLIENT_DATA.size() + SERVER_DATA.size()];
    REQUIRE(complete(client, pair.client, [&] { return SSL_write(client, CLIENT_DATA.data(), CLIENT_DATA.size()); }) ==
            static_cast<int>(CLIENT_DATA.size()));
    int n = complete(server, pair.server, [&] { return SSL_read(server, buf, sizeof(buf)); });
    REQUIRE(n > 0);
    CHECK(std::string_view{buf, static_cast<size_t>(n)} == CLIENT_DATA);

    REQUIRE(complete(server, pair.server, [&] { return SSL_write(server, SERVER_DATA.data(), SERVER_DATA.size()); }) ==
            static_cast<int>(SERVER_DATA.size()));
    n = complete(client, pair.client, [&] { return SSL_read(client, buf, sizeof(buf)); });
    REQUIRE(n > 0);
    CHECK(std::string_view{buf, static_cast<size_t>(n)} == SERVER_DATA);

    int ret;
    while ((ret = SSL_shutdown(client)) < 0) {
      REQUIRE(wait_for_io(client, pair.client, ret));
    }
    ret = complete(server, pair.server, [&] { return SSL_read(server, buf, sizeof(buf)); });
    CHECK(ret == 0);
    CHECK(SSL_get_error(server, ret) == SSL_ERROR_ZERO_RETURN);
  }
};

void
check_userspace_tls(TLSLoopback &conn, BIO *bio)
{
  CHECK_FALSE(kernel_tls_engaged(conn.pair.client, TLS_TX));
  CHECK_FALSE(kernel_tls_engaged(conn.pair.client, TLS_RX));
  CHECK_FALSE(BIO_get_ktls_send(bio));
  CHECK_FALSE(BIO_get_ktls_recv(bio));
  conn.check_round_trip_and_close();
}
} // namespace

TEST_CASE("BIO_s_fastopen keeps TLS in userspace with SSL_OP_ENABLE_KTLS", "[bio_fastopen][ktls]")
{
  SSLCtxPtr server_ctx = make_server_ctx();
  SSLCtxPtr client_ctx{SSL_CTX_new(TLS_client_method()), &SSL_CTX_free};
  REQUIRE(client_ctx != nullptr);

  // Control: the library socket BIO with the option engages kTLS where the host and library can.
  {
    TLSLoopback control{server_ctx.get(), client_ctx.get()};
    REQUIRE(SSL_set_fd(control.client, control.pair.client) == 1);
    SSL_set_options(control.client, SSL_OP_ENABLE_KTLS);
    control.handshake();
    if (!kernel_tls_engaged(control.pair.client, TLS_TX)) {
      SKIP("kTLS unavailable on this host");
    }
    CHECK(BIO_get_ktls_send(SSL_get_wbio(control.client)));
  }

  SECTION("The BIO's ctrl refuses kTLS when the option is set after the factory")
  {
    TLSLoopback conn{server_ctx.get(), client_ctx.get()};
    BIO        *bio = BIO_fastopen_new_for_ssl(conn.client, conn.pair.client);
    REQUIRE(bio != nullptr);
    SSL_set_bio(conn.client, bio, bio);
    SSL_set_options(conn.client, SSL_OP_ENABLE_KTLS);
    conn.handshake();
    check_userspace_tls(conn, bio);
  }
  // End-to-end check. Only the option check depends on the clear, as the ctrl guard alone keeps TLS in userspace.
  SECTION("BIO_fastopen_new_for_ssl clears the option set on the SSL_CTX")
  {
    SSL_CTX_set_options(client_ctx.get(), SSL_OP_ENABLE_KTLS);
    TLSLoopback conn{server_ctx.get(), client_ctx.get()};
    BIO        *bio = BIO_fastopen_new_for_ssl(conn.client, conn.pair.client);
    REQUIRE(bio != nullptr);
    SSL_set_bio(conn.client, bio, bio);
    CHECK((SSL_get_options(conn.client) & SSL_OP_ENABLE_KTLS) == 0);
    conn.handshake();
    check_userspace_tls(conn, bio);
  }
}
#endif
