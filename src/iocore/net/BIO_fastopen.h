/** @file
 *
 *  OpenSSL socket BIO that does TCP Fast Open.
 *
 *  @par License
 *
 *  Licensed to the Apache Software Foundation (ASF) under one
 *  or more contributor license agreements.  See the NOTICE file
 *  distributed with this work for additional information
 *  regarding copyright ownership.  The ASF licenses this file
 *  to you under the Apache License, Version 2.0 (the
 *  "License"); you may not use this file except in compliance
 *  with the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

#pragma once

#include "tscore/ink_config.h"

#include <openssl/bio.h>
#include <openssl/ssl.h>
#include <sys/socket.h>

// Return a BIO_METHOD for a socket BIO that implements TCP Fast Open.
const BIO_METHOD *BIO_s_fastopen();

// New BIO_s_fastopen() BIO on fd for ssl; Clears SSL_OP_ENABLE_KTLS on ssl: This BIO's reads and writes ignore kTLS record types.
BIO *BIO_fastopen_new_for_ssl(SSL *ssl, int fd);

// Set destination address for a BIO for a fastopen TCP socket where the local host is the client.
void BIO_fastopen_set_dest_addr(BIO *bio, const sockaddr *dest_addr);

// Writes use send(MSG_MORE) whilst *more is true; nullptr keeps write(). The flag must outlive the BIO.
void BIO_fastopen_set_more_flag(BIO *bio, const bool *more);

// False when the TLS library lacks BIO ex-data, which BIO_fastopen_set_more_flag() needs.
constexpr bool
BIO_fastopen_more_flag_supported()
{
#if defined(HAVE_BIO_GET_EX_NEW_INDEX) && defined(HAVE_BIO_GET_EX_DATA) && defined(HAVE_BIO_SET_EX_DATA)
  return true;
#else
  return false;
#endif
}
