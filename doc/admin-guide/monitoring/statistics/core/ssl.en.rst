.. Licensed to the Apache Software Foundation (ASF) under one
   or more contributor license agreements.  See the NOTICE file
   distributed with this work for additional information
   regarding copyright ownership.  The ASF licenses this file
   to you under the Apache License, Version 2.0 (the
   "License"); you may not use this file except in compliance
   with the License.  You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing,
   software distributed under the License is distributed on an
   "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
   KIND, either express or implied.  See the License for the
   specific language governing permissions and limitations
   under the License.

.. include:: ../../../../common.defs

.. _admin-stats-core-ssl:

SSL/TLS
*******

.. ts:stat:: global proxy.process.ssl.origin_server_bad_cert integer
   :type: counter

   Indicates the number of certificates presented by origin servers which
   contained invalid information, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.origin_server_cert_verify_failed integer
   :type: counter

   The number of origin server SSL certificates presented which failed
   verification, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.origin_server_decryption_failed integer
   :type: counter

   The number of SSL connections to origin servers which returned data that
   could not be properly decrypted, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.origin_server_expired_cert integer
   :type: counter

   The number of SSL connections to origin servers for which expired origin
   certificates were presented, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.origin_server_other_errors integer
   :type: counter

   The number of SSL connections to origin servers which encountered otherwise
   uncategorized errors, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.origin_server_revoked_cert integer
   :type: counter

   The number of SSL connections to origin servers during which a revoked
   certificate was presented by the origin, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.origin_server_unknown_ca integer
   :type: counter

   The number of SSL connections to origin servers during which the origin
   presented a certificate signed by an unrecognized Certificate Authority,
   since statistics collection began.

.. ts:stat:: global proxy.process.ssl.origin_server_unknown_cert integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.origin_server_wrong_version integer
   :type: counter

   The number of SSL connections to origin servers which were terminated due to
   unsupported SSL/TLS protocol versions, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.client_hello_raw_parse_failure integer
   :type: counter

   The number of inbound TLS handshakes whose raw ClientHello extensions could
   not be parsed, since statistics collection began. Only OpenSSL builds parse
   the raw ClientHello. OpenSSL rejects such malformed ClientHellos too, most of
   them before any plugin sees the ClientHello, so these handshakes do not
   complete and this counter does not indicate missing fingerprints. If a plugin
   does see one, ``TSClientHello::get_extension_types()`` falls back to the
   extensions OpenSSL recognizes.

.. ts:stat:: global proxy.process.ssl.ssl_error_ssl integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_error_syscall integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_error_async integer
   :type: counter

   Track the number of times OpenSSL async jobs paused.

.. ts:stat:: global proxy.process.ssl.ssl_session_cache_eviction integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_session_cache_hit integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_origin_session_cache_hit integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_session_cache_lock_contention integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_session_cache_miss integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_session_cache_timeout integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_origin_session_cache_miss integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_origin_session_cache_timeout integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_session_cache_new_session integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_sni_name_set_failure integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.ssl_multicert_load_failures integer
   :type: counter

   Counts certificates that failed to load during live SSL configuration reloads
   triggered by :program:`traffic_ctl`.
   When :ts:cv:`proxy.config.ssl.server.multicert.partial_reload` is enabled, failed
   certificates are skipped and the remaining valid certificates are committed.  This
   counter increments regardless of that setting and can be used to alert on cert
   load failures even in strict (default) mode.

   .. note::

      This counter does not include failures from the initial startup load,
      nor from the QUIC certificate loader (``QUICCertConfig``).  The QUIC
      loader uses the same :file:`ssl_multicert.yaml` but tracks its own
      load state independently and does not increment this counter.
      TLS startup failures are only visible in :file:`diags.log`.

.. ts:stat:: global proxy.process.ssl.total_handshake_time integer
   :type: counter
   :units: milliseconds

   The total amount of time spent performing SSL/TLS handshakes for new sessions
   since statistics collection began.

.. ts:stat:: global proxy.process.ssl.total_attempts_handshake_count_in integer
   :type: counter

   The total number of inbound SSL/TLS handshake attempts received since
   statistics collection began.

.. ts:stat:: global proxy.process.ssl.total_success_handshake_count_in integer
   :type: counter

   The total number of inbound SSL/TLS handshakes successfully performed since
   statistics collection began.

.. ts:stat:: global proxy.process.ssl.total_attempts_handshake_count_out integer
   :type: counter

   The total number of outbound SSL/TLS handshake attempts made since
   statistics collection began.

.. ts:stat:: global proxy.process.ssl.total_success_handshake_count_out integer
   :type: counter

   The total number of outbound SSL/TLS handshakes successfully performed since
   statistics collection began.

.. ts:stat:: global proxy.process.ssl.origin_server_total_sslv3 integer
   :type: counter

   The number of successful outbound handshakes that negotiated SSLv3.

.. ts:stat:: global proxy.process.ssl.origin_server_total_tlsv1 integer
   :type: counter

   The number of successful outbound handshakes that negotiated TLSv1.0.

.. ts:stat:: global proxy.process.ssl.origin_server_total_tlsv11 integer
   :type: counter

   The number of successful outbound handshakes that negotiated TLSv1.1.

.. ts:stat:: global proxy.process.ssl.origin_server_total_tlsv12 integer
   :type: counter

   The number of successful outbound handshakes that negotiated TLSv1.2.

.. ts:stat:: global proxy.process.ssl.origin_server_total_tlsv13 integer
   :type: counter

   The number of successful outbound handshakes that negotiated TLSv1.3.

.. ts:stat:: global proxy.process.ssl.total_ticket_keys_renewed integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.total_tickets_created integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.total_tickets_no_certificate integer
   :type: counter

   The number of session ticket operations skipped because the certificate context selected by
   the connection's destination address has no certificate to bind the ticket keys to, or deriving
   the keys from it failed. No ticket is issued or accepted for such a connection. A ``dest_ip``
   entry with ``action: tunnel`` is not counted; connections to it use the global ticket keys.

.. ts:stat:: global proxy.process.ssl.total_tickets_not_found integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.total_tickets_renewed integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.total_tickets_verified integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.total_tickets_verified_old_key integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.user_agent_bad_cert integer
   :type: counter

   Incoming client SSL connections which have presented invalid data in lieu of
   a client certificate, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_cert_verify_failed integer
   :type: counter

   Incoming client SSL connections which presented a client certificate that did
   not pass verification, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_decryption_failed integer
   :type: counter

   Incoming client SSL connections which failed to be properly decrypted, since
   statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_expired_cert integer
   :type: counter

   Incoming client SSL connections which presented a client certificate that had
   already expired, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_other_errors integer
   :type: counter

   Incoming client SSL connections which experienced otherwise uncategorized
   errors, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_resumed_cert_rejected integer
   :type: counter

   Incoming client SSL connections rejected because the session they resumed
   carried no client certificate where the current SNI's :file:`sni.yaml`
   ``verify_client`` policy requires one, since statistics collection began.
   Sessions are normally bound to the SNI and ``verify_client`` policy that
   issued them, and a session offered under a different policy is declined by
   the TLS library and completes a full handshake instead, so this counter is
   usually zero. It can still be reached where that binding cannot be applied
   before the TLS library selects a session: on a build providing neither
   ClientHello callback, and on |TS| built against OpenSSL when a plugin changes
   client verification from a ``TS_EVENT_SSL_CERT`` hook.

.. ts:stat:: global proxy.process.ssl.user_agent_revoked_cert integer
   :type: counter

   Incoming client SSL connections which presented a client certificate that had
   been revoked, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_decryption_failed_or_bad_record_mac integer
   :type: counter

   Incoming client SSL connections which failed decryption or had a mismatched
   MAC, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_http_request integer
   :type: counter

   Incoming client SSL connections which attempted to use plaintext HTTP without
   SSL encryption, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_inappropriate_fallback integer
   :type: counter

   Incoming client SSL connections which used a fallback to an older TLS version
   that |TS| doesn't support, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_no_shared_cipher integer
   :type: counter

   Incoming client SSL connections which failed due to no match in supported
   ciphers between the client and |TS|, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_version_too_high integer
   :type: counter

   Incoming client SSL connections which failed due to the client only
   supporting TLS versions that are too high for |TS| to support, since
   statistics collection began.

   This stat is only incremented when |TS| is built against an SSL library, such
   as OpenSSL, that supports the ``SSL_R_VERSION_TOO_HIGH`` error.

.. ts:stat:: global proxy.process.ssl.user_agent_version_too_low integer
   :type: counter

   Incoming client SSL connections which failed due to the client only
   supporting TLS versions that are too low for |TS| to accept, since statistics
   collection began.

   This stat is only incremented when |TS| is built against an SSL library, such
   as OpenSSL, that supports the ``SSL_R_VERSION_TOO_LOW`` error.

.. ts:stat:: global proxy.process.ssl.user_agent_session_hit integer
   :type: counter

   Incoming client SSL connections which successfully used a previously
   negotiated session, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_session_miss integer
   :type: counter

   Incoming client SSL connections which proposed a session for resumption but
   were not in the session cache, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_sessions integer
   :type: counter

   A counter indicating the number of SSL sessions negotiated for incoming
   client connections, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_session_timeout integer
   :type: counter

   Incoming client SSL connections which terminated with an expired session,
   since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_unknown_ca integer
   :type: counter

   Incoming client SSL connections which presented a client certificate signed
   by an unrecognized Certificate Authority, since statistics collection began.

.. ts:stat:: global proxy.process.ssl.user_agent_unknown_cert integer
   :type: counter

.. ts:stat:: global proxy.process.ssl.user_agent_wrong_version integer
   :type: counter

   Incoming client SSL connections terminated due to an unsupported or disabled
   version of SSL/TLS, since statistics collection began.

.. ts:stat:: global proxy.process.tunnel.current_active_connections integer
   :type: gauge

   A gauge of current active SNI Routing Tunnels.

.. ts:stat:: global proxy.process.tunnel.total_client_connections_tls_tunnel integer
   :type: counter

   Total number of TCP connections for TLS tunnels where the far end is the client
   created based on a ``tunnel_route`` key in a table in the :file:`sni.yaml` file.

.. ts:stat:: global proxy.process.tunnel.current_client_connections_tls_tunnel integer
   :type: counter

   Current number of TCP connections for TLS tunnels where the far end is the client
   created based on a ``tunnel_route`` key in a table in the :file:`sni.yaml` file.

.. ts:stat:: global proxy.process.tunnel.total_client_connections_tls_forward integer
   :type: counter

   Total number of TCP connections for TLS tunnels where the far end is the client
   created based on a ``forward_route`` key in a table in the :file:`sni.yaml` file.

.. ts:stat:: global proxy.process.tunnel.current_client_connections_tls_forward integer
   :type: counter

   Current number of TCP connections for TLS tunnels where the far end is the client
   created based on a ``forward_route`` key in a table in the :file:`sni.yaml` file.

.. ts:stat:: global proxy.process.tunnel.total_client_connections_tls_partial_blind integer
   :type: counter

   Total number of TCP connections for TLS tunnels where the far end is the client
   created based on a ``partial_blind_route`` key in a table in the :file:`sni.yaml` file.

.. ts:stat:: global proxy.process.tunnel.current_client_connections_tls_partial_blind integer
   :type: counter

   Current number of TCP connections for TLS tunnels where the far end is the client
   created based on a ``partial_blind_route`` key in a table in the :file:`sni.yaml` file.

.. ts:stat:: global proxy.process.tunnel.total_client_connections_tls_http integer
   :type: counter

   Total number of TLS connections for tunnels where the far end is the client
   initiated with an HTTP request.

.. ts:stat:: global proxy.process.tunnel.current_client_connections_tls_http integer
   :type: counter

   Current number of TLS connections for tunnels where the far end is the client
   initiated with an HTTP request.

.. ts:stat:: global proxy.process.tunnel.total_server_connections_tls integer
   :type: counter

   Total number of TCP connections for TLS tunnels where the far end is the server
   created based on a ``partial_blind_route`` key in a table in the :file:`sni.yaml` file.

.. ts:stat:: global proxy.process.tunnel.current_server_connections_tls integer
   :type: counter

   Current number of TCP connections for TLS tunnels where the far end is the server
   created based on a ``partial_blind_route`` key in a table in the :file:`sni.yaml` file.

.. _pre-warming-tls-tunnel-stats:

Pre-warming TLS Tunnel
----------------------

Stats for Pre-warming TLS Tunnel is registered dynamically. The ``POOL`` in below represents combination of ``<Hostname of destination>.<Type of Tunnel>.<ALPN Name (if there)>``.

.. ts:stat:: global proxy.process.tunnel.prewarm.POOL.current_init integer
   :type: gauge

   Represents the current number of initializing connections in the pool.

.. ts:stat:: global proxy.process.tunnel.prewarm.POOL.current_open integer
   :type: gauge

   Represents the current number of established connections in the pool.

.. ts:stat:: global proxy.process.tunnel.prewarm.POOL.total_hit integer
   :type: counter

   Represents the total number of pre-warmed connection is used.

.. ts:stat:: global proxy.process.tunnel.prewarm.POOL.total_miss integer
   :type: counter

   Represents the total number of pre-warmed connection is not used.

.. ts:stat:: global proxy.process.tunnel.prewarm.POOL.total_handshake_time integer
   :type: counter

   Represents the total number of handshake duration of pre-warming.

.. ts:stat:: global proxy.process.tunnel.prewarm.POOL.total_handshake_count integer
   :type: counter

   Represents the total number of handshake time of pre-warming.

.. ts:stat:: global proxy.process.tunnel.prewarm.POOL.total_retry integer
   :type: counter

   Represents the total number of pre-warming retry.

.. ts:stat:: global proxy.process.ssl.cert_compress.zlib integer
   :type: counter

   The number of times a server certificate was compressed with zlib during a
   TLS handshake.

.. ts:stat:: global proxy.process.ssl.cert_compress.zlib_failure integer
   :type: counter

   The number of times zlib compression of a server certificate failed.

.. ts:stat:: global proxy.process.ssl.cert_decompress.zlib integer
   :type: counter

   The number of times a certificate received from an origin server was
   decompressed with zlib.

.. ts:stat:: global proxy.process.ssl.cert_decompress.zlib_failure integer
   :type: counter

   The number of times zlib decompression of a certificate failed.

.. ts:stat:: global proxy.process.ssl.cert_compress.brotli integer
   :type: counter

   The number of times a server certificate was compressed with Brotli during a
   TLS handshake.

.. ts:stat:: global proxy.process.ssl.cert_compress.brotli_failure integer
   :type: counter

   The number of times Brotli compression of a server certificate failed.

.. ts:stat:: global proxy.process.ssl.cert_decompress.brotli integer
   :type: counter

   The number of times a certificate received from an origin server was
   decompressed with Brotli.

.. ts:stat:: global proxy.process.ssl.cert_decompress.brotli_failure integer
   :type: counter

   The number of times Brotli decompression of a certificate failed.

.. ts:stat:: global proxy.process.ssl.cert_compress.zstd integer
   :type: counter

   The number of times a server certificate was compressed with zstd during a
   TLS handshake.

.. ts:stat:: global proxy.process.ssl.cert_compress.zstd_failure integer
   :type: counter

   The number of times zstd compression of a server certificate failed.

.. ts:stat:: global proxy.process.ssl.cert_decompress.zstd integer
   :type: counter

   The number of times a certificate received from an origin server was
   decompressed with zstd.

.. ts:stat:: global proxy.process.ssl.cert_decompress.zstd_failure integer
   :type: counter

   The number of times zstd decompression of a certificate failed.

.. _admin-stats-ssl-ktls:

Kernel TLS
----------

The ``proxy.process.ssl.ktls`` metrics exist only where |TS| moves TLS transmit
to the kernel itself: BoringSSL on Linux, in a build not configured with
``-DENABLE_ATS_KTLS=OFF``. See :ts:cv:`proxy.config.ssl.ktls.enabled`.

.. ts:stat:: global proxy.process.ssl.ktls.tx_switched integer
   :type: counter

   Connections whose transmit side moved to kernel TLS.

.. ts:stat:: global proxy.process.ssl.ktls.tx_switched_aes128 integer
   :type: counter

   Kernel TLS switches with TLS_AES_128_GCM_SHA256.

.. ts:stat:: global proxy.process.ssl.ktls.tx_switched_aes256 integer
   :type: counter

   Kernel TLS switches with TLS_AES_256_GCM_SHA384.

.. ts:stat:: global proxy.process.ssl.ktls.tx_switched_chacha integer
   :type: counter

   Kernel TLS switches with TLS_CHACHA20_POLY1305_SHA256.

.. ts:stat:: global proxy.process.ssl.ktls.tx_active integer
   :type: gauge

   Live connections with kernel TLS transmit.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_version integer
   :type: counter

   Connections left on BoringSSL because they negotiated a version other than
   TLS 1.3.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_cipher integer
   :type: counter

   Connections left on BoringSSL because their cipher is not allowed by
   :ts:cv:`proxy.config.ssl.ktls.ciphers` or not supported by the kernel.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_early_data integer
   :type: counter

   Connections left on BoringSSL because of accepted early data or an
   unfinished handshake.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_record_size integer
   :type: counter

   Connections left on BoringSSL because
   :ts:cv:`proxy.config.ssl.max_record_size` is not ``0``.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_tunnel integer
   :type: counter

   Outbound, tunnelled and QMUX connections, which stay on BoringSSL.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_ulp_unavailable integer
   :type: counter

   Connections left on BoringSSL because the kernel TLS module is unavailable.
   The first connection whose ``TCP_ULP`` fails with ``ENOENT`` or
   ``ENOPROTOOPT`` turns |TS|-managed kernel TLS off until |TS| restarts, so
   every later connection counts here without trying;
   ``proxy.process.ssl.ktls.cap.ulp`` reads ``0`` from then on.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_not_connected integer
   :type: counter

   Connections left on BoringSSL because the peer closed before the switch.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_ulp_error integer
   :type: counter

   Connections left on BoringSSL because setting the TLS ULP failed.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_tx_error integer
   :type: counter

   Connections left on BoringSSL because the kernel refused the transmit keys.

.. ts:stat:: global proxy.process.ssl.ktls.fallback_flush integer
   :type: counter

   Connections left on BoringSSL because flushing BoringSSL before the switch
   failed or kept blocking.

.. ts:stat:: global proxy.process.ssl.ktls.switch_deferred integer
   :type: counter

   Switches deferred to the next write because the pre-switch flush would
   block.

.. ts:stat:: global proxy.process.ssl.ktls.sni_disabled integer
   :type: counter

   Connections that skipped the switch to kernel TLS because their
   :file:`sni.yaml` entry sets ``ktls: false``. They count here only where |TS|
   could run kernel TLS (the kernel takes the TLS ULP and a cipher of
   :ts:cv:`proxy.config.ssl.ktls.ciphers`), and under no ``fallback_*``
   counter.

.. ts:stat:: global proxy.process.ssl.ktls.peer_key_update integer
   :type: counter

   KeyUpdate messages received on kernel TLS connections.

.. ts:stat:: global proxy.process.ssl.ktls.peer_key_update_requested integer
   :type: counter

   Received KeyUpdate messages that request one in return.

.. ts:stat:: global proxy.process.ssl.ktls.close_unexpected_bssl_write integer
   :type: counter

   Kernel TLS connections closed because BoringSSL wrote after the switch
   without its message callback seeing a handshake message or alert.

.. ts:stat:: global proxy.process.ssl.ktls.close_forced integer
   :type: counter

   Kernel TLS connections closed with nothing sent because BoringSSL had to
   send a KeyUpdate or an alert, which |TS| does not pass to the kernel.

.. ts:stat:: global proxy.process.ssl.ktls.close_notify_sent integer
   :type: counter

   close_notify alerts sent as kernel TLS control records.

.. ts:stat:: global proxy.process.ssl.ktls.close_notify_eagain integer
   :type: counter

   Kernel TLS connections whose close_notify found the socket full, counted
   once per connection. The close drainer retries the alert while it holds the
   socket, and counts it in ``proxy.process.ssl.ktls.close_notify_sent`` once
   sent.

.. ts:stat:: global proxy.process.ssl.ktls.close_with_queue integer
   :type: counter

   Kernel TLS connections that sent or queued close_notify while TCP held bytes
   it had not sent, counted once per connection.

.. ts:stat:: global proxy.process.ssl.ktls.record_flush integer
   :type: counter

   Open kernel TLS records closed by a zero-length control message, on a push
   or at close.

.. ts:stat:: global proxy.process.ssl.ktls.cork_tail_push integer
   :type: counter

   Pushes on kernel TLS connections after a write handed off with more to come.

.. ts:stat:: global proxy.process.ssl.ktls.close_drain_deferred integer
   :type: counter

   Closed kernel TLS connections whose socket was held until TCP had its bytes
   acknowledged. Not counted while
   :ts:cv:`proxy.config.ssl.ktls.close_drain_timeout` is ``0``.

.. ts:stat:: global proxy.process.ssl.ktls.close_drain_timeout_unsent integer
   :type: counter

   Held sockets closed at :ts:cv:`proxy.config.ssl.ktls.close_drain_timeout`
   with bytes TCP had not yet sent, so possibly with records lost.

.. ts:stat:: global proxy.process.ssl.ktls.close_drain_timeout_unacked integer
   :type: counter

   Held sockets closed at :ts:cv:`proxy.config.ssl.ktls.close_drain_timeout`
   once TCP had sent everything it held but not had it all acknowledged, so a
   record may still have been in the kernel TLS queue.

.. ts:stat:: global proxy.process.ssl.ktls.close_drain_overflow integer
   :type: counter

   Held sockets closed early, oldest first, to make room for a newly closed one
   when their thread held its limit (see
   :ts:cv:`proxy.config.ssl.ktls.close_drain_timeout`).

.. ts:stat:: global proxy.process.ssl.ktls.close_drain_held integer
   :type: gauge

   Closed kernel TLS sockets the close drainer holds now, across all threads.
   They still count in ``proxy.process.net.connections_currently_open``.

.. ts:stat:: global proxy.process.ssl.ktls.cap.ulp integer
   :type: gauge

   ``1`` if the kernel TLS ULP is usable. A connection whose ``TCP_ULP`` fails
   with ``ENOENT`` or ``ENOPROTOOPT``, as when the ``tls`` module has gone, sets
   it to ``0`` until |TS| restarts; loading the module and probing again does
   not undo that.

.. ts:stat:: global proxy.process.ssl.ktls.cap.probed integer
   :type: gauge

   ``1`` once |TS| has probed the kernel, which it does only when kernel TLS is
   enabled; until then every ``proxy.process.ssl.ktls.cap`` gauge reads ``0``.
   The gauges keep the last probe's values while kernel TLS is off.

.. ts:stat:: global proxy.process.ssl.ktls.cap.tx13_aes128 integer
   :type: gauge

   ``1`` if the kernel accepts TLS 1.3 AES-128-GCM transmit keys.

.. ts:stat:: global proxy.process.ssl.ktls.cap.tx13_aes256 integer
   :type: gauge

   ``1`` if the kernel accepts TLS 1.3 AES-256-GCM transmit keys.

.. ts:stat:: global proxy.process.ssl.ktls.cap.tx13_chacha integer
   :type: gauge

   ``1`` if the kernel accepts TLS 1.3 ChaCha20-Poly1305 transmit keys.

.. ts:stat:: global proxy.process.ssl.ktls.cap.tx_rekey integer
   :type: gauge

   ``1`` if the kernel accepts new transmit keys on a connection that has them.

.. ts:stat:: global proxy.process.ssl.ktls.cap.tx_max_payload integer
   :type: gauge

   ``1`` if the kernel supports ``TLS_TX_MAX_PAYLOAD_LEN``.

.. ts:stat:: global proxy.process.ssl.ktls.cap.cmsg_flush integer
   :type: gauge

   ``1`` if a zero-length control message closes the open kernel TLS record.
