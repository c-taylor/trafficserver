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
#include "tsutil/Metrics.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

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

/// Bit for @a c in a cipher set.
constexpr uint8_t
cipher_bit(Cipher c)
{
  return static_cast<uint8_t>(1u << static_cast<uint8_t>(c));
}

/// Parse a ':' or ',' separated list of IANA names (proxy.config.ssl.ktls.ciphers) into a cipher set; unknown names go to @a
/// unknown.
uint8_t parse_ciphers(std::string_view list, std::vector<std::string_view> *unknown = nullptr);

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

/// Why a connection stays on userspace TLS.
enum class Fallback : uint8_t {
  NONE,
  VERSION,
  CIPHER,
  EARLY_DATA,
  RECORD_SIZE,
  TUNNEL,
  ULP_UNAVAILABLE,
  NOT_CONNECTED,
  ULP_ERROR,
  TX_ERROR,
  FLUSH,
  PENDING_WRITE, ///< An SSL_write retry is pending; not counted.
};

/// Connection facts the switch depends on.
struct Eligibility {
  bool     inbound    = false;
  bool     tunnel     = false; ///< Blind tunnel, SNI routing or QMUX.
  uint16_t version    = 0;
  bool     in_init    = false;
  bool     early_data = false;
  Cipher   cipher     = Cipher::NONE;
  uint8_t  allowed    = 0; ///< proxy.config.ssl.ktls.ciphers.
  int      max_record = 0; ///< proxy.config.ssl.max_record_size; must be 0.
  int64_t  redo_write = 0; ///< A pending SSL_write retry.
};

struct Caps;

/// First reason @a e cannot switch to kTLS TX, or Fallback::NONE.
Fallback check_eligibility(const Eligibility &e, const Caps &c);

/// Classify a TCP_ULP errno.
Fallback classify_ulp_errno(int err);

/// Count @a f in its fallback_* metric.
void count_fallback(Fallback f);

/// TLS record content type of an alert (RFC 8446 section 5.1).
constexpr uint8_t RECORD_TYPE_ALERT = 21;
/// A close_notify alert body: level warning, description close_notify (RFC 8446 section 6).
constexpr uint8_t CLOSE_NOTIFY_ALERT[] = {1, 0};

#if TS_HAS_ATS_KTLS
/// TCP_ULP "tls"; returns 0 or errno.
int enable_ulp(int fd);

/// Whether a write on @a fd would not block, or would fail at once: either way no EPOLLOUT edge is due.
bool write_ready(int fd);

/// TLS_TX from @a ci; returns 0 or errno. The commit point: afterwards the kernel encrypts every write.
int set_tx(int fd, const CryptoInfo &ci, size_t ci_len);

/// Close the open record with a zero-length type-23 cmsg; returns 0 or errno. EAGAIN means it is closed and queued.
int flush_record(int fd);

enum class Control { OK, WOULD_BLOCK, ERROR };

/// Send @a body as one record of @a type: first flush the open record, so EL9 cannot send the control record as data.
Control send_control(int fd, uint8_t type, std::span<const uint8_t> body);

/// send_control() with a close_notify alert.
Control send_close_notify_record(int fd);

/// TCP bytes queued but not yet sent (SIOCOUTQNSD), or -errno; kTLS's own queue is not counted.
int unsent_bytes(int fd);

/// TCP bytes queued until acknowledged, sent or not (SIOCOUTQ), or -errno; kTLS's own queue is not counted.
int queued_bytes(int fd);

/// Whether TCP has closed @a fd's connection: reset, or retransmission timed out.
bool tcp_closed(int fd);
#endif

/// The largest TLS record payload (RFC 8446 section 5.1).
constexpr uint16_t MAX_RECORD_PAYLOAD = 16384;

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
  /// The ciphers TLS_TX accepts, as a cipher set.
  constexpr uint8_t
  cipher_set() const
  {
    return static_cast<uint8_t>((tx13_aes128 ? cipher_bit(Cipher::AES_128_GCM) : 0) |
                                (tx13_aes256 ? cipher_bit(Cipher::AES_256_GCM) : 0) |
                                (tx13_chacha ? cipher_bit(Cipher::CHACHA20_POLY1305) : 0));
  }
  bool operator==(const Caps &) const = default;
};

/// Who runs kTLS on new connections.
enum class Mode : uint8_t { NONE, LIBRARY, ATS };

/// The mode for proxy.config.ssl.ktls.enabled: the TLS library's own kTLS where it has one, else ATS-managed TX where built and
/// the kernel @a c accepts a cipher of the set @a ciphers.
constexpr Mode
mode_for(bool enabled, bool library_ktls, bool ats_ktls, const Caps &c, uint8_t ciphers)
{
  if (!enabled) {
    return Mode::NONE;
  }
  if (library_ktls) {
    return Mode::LIBRARY;
  }
  return ats_ktls && c.ulp && (c.cipher_set() & ciphers) != 0 ? Mode::ATS : Mode::NONE;
}

/// Who can run kTLS on new connections, and whether they do without an sni.yaml ktls; stored and read as one value.
struct Policy {
  Mode available  = Mode::NONE; ///< mode_for() with kTLS enabled: what the library, the build and the kernel can do.
  bool by_default = false;      ///< proxy.config.ssl.ktls.enabled.

  /// The mode for a connection whose sni.yaml ktls is @a sni, which wins over proxy.config.ssl.ktls.enabled when set.
  constexpr Mode
  for_connection(std::optional<bool> sni) const
  {
    return sni.value_or(by_default) ? available : Mode::NONE;
  }

  /// The mode for a connection without an sni.yaml ktls: mode_for() with proxy.config.ssl.ktls.enabled.
  constexpr Mode
  default_mode() const
  {
    return for_connection(std::nullopt);
  }

  /// Whether sni.yaml ktls @a sni keeps a connection from trying ATS-managed kTLS.
  constexpr bool
  sni_disabled(std::optional<bool> sni) const
  {
    return sni.has_value() && !*sni && available == Mode::ATS;
  }
};

// Net threads load it on every handshake.
static_assert(std::atomic<Policy>::is_always_lock_free);

/// The Policy for proxy.config.ssl.ktls.enabled @a enabled; other arguments as for mode_for().
constexpr Policy
policy_for(bool enabled, bool library_ktls, bool ats_ktls, const Caps &c, uint8_t ciphers)
{
  return {mode_for(true, library_ktls, ats_ktls, c, ciphers), enabled};
}

/// What connections whose sni.yaml entry sets ktls: true get.
enum class NamedMode : uint8_t {
  UNUSED,      ///< No name sets ktls: true.
  ATS,         ///< ATS-managed kTLS TX.
  LIBRARY,     ///< The TLS library's kTLS.
  UNSUPPORTED, ///< None: neither the TLS library nor the build has kTLS.
  KERNEL,      ///< None: the kernel takes no TLS ULP, or no cipher of proxy.config.ssl.ktls.ciphers.
  CORKED,      ///< None: proxy.config.ssl.server.write_msg_more installs the corking BIO, which carries no library kTLS.
};

/// The NamedMode for @a p where an sni.yaml name sets ktls: true (@a sni_wanted), the corking BIO in use if @a corked; other
/// arguments as for mode_for().
constexpr NamedMode
named_mode(const Policy &p, bool sni_wanted, bool library_ktls, bool ats_ktls, bool corked)
{
  if (!sni_wanted) {
    return NamedMode::UNUSED;
  }
  switch (p.available) {
  case Mode::ATS:
    return NamedMode::ATS;
  case Mode::LIBRARY:
    return corked ? NamedMode::CORKED : NamedMode::LIBRARY;
  case Mode::NONE:
    break;
  }
  return library_ktls || ats_ktls ? NamedMode::KERNEL : NamedMode::UNSUPPORTED;
}

/// What SSL and sni.yaml loads keep between kTLS updates.
struct LoadState {
  bool                enabled = false;                ///< proxy.config.ssl.ktls.enabled at the last SSL load.
  std::optional<bool> sni_wanted;                     ///< An sni.yaml name sets ktls: true; unset until sni.yaml has loaded.
  bool                ats_wanted = false;             ///< ATS-managed kTLS was wanted, by the record or a name.
  NamedMode           named      = NamedMode::UNUSED; ///< The last NamedMode.
};

/// What a load does before it stores the Policy.
struct LoadStep {
  std::optional<bool> probe;                 ///< The startup() argument; unset: no call.
  bool                warn_settings = false; ///< ATS-managed kTLS became wanted: warn about settings that keep it off.
};

/// Fold an SSL load's @a enabled or an sni.yaml load's @a sni_wanted into @a state; unset arguments keep what @a state has.
/// Other arguments as for mode_for().
constexpr LoadStep
on_load(LoadState &state, std::optional<bool> enabled, std::optional<bool> sni_wanted, bool library_ktls, bool ats_ktls)
{
  state.enabled = enabled.value_or(state.enabled);
  if (sni_wanted.has_value()) {
    state.sni_wanted = sni_wanted;
  }
  const bool sni = state.sni_wanted.value_or(false);
  LoadStep   step;
  // With the record at 0, wait for sni.yaml: a ktls: true name may yet want the probe.
  if (state.enabled || state.sni_wanted.has_value()) {
    step.probe = state.enabled || sni;
  }
  const bool ats_wanted = ats_ktls && !library_ktls && (state.enabled || sni);
  step.warn_settings    = ats_wanted && !state.ats_wanted;
  state.ats_wanted      = ats_wanted;
  return step;
}

/// Record @a named in @a state; returns whether to log it: it changed, and some name sets ktls: true.
constexpr bool
note_named(LoadState &state, NamedMode named)
{
  const bool changed = named != state.named;
  state.named        = named;
  return changed && named != NamedMode::UNUSED;
}

/// The last probe's capabilities, with ulp cleared after disable_ulp(); all false before the first probe or where ATS kTLS is not
/// built.
Caps caps();

/// Clear Caps::ulp after a runtime ENOENT from TCP_ULP, until restart.
void disable_ulp();

/// Probe the kernel if @a wanted and the previous call was not, then log the capabilities and publish the cap gauges; an unwanted
/// call probes nothing and leaves caps() and the gauges as the last probe found them. No-op where ATS kTLS is not built.
void startup(bool wanted);

/// Metrics under proxy.process.ssl.ktls.
struct Stats {
  ts::Metrics::Counter::AtomicType *tx_switched                 = nullptr;
  ts::Metrics::Counter::AtomicType *tx_switched_aes128          = nullptr;
  ts::Metrics::Counter::AtomicType *tx_switched_aes256          = nullptr;
  ts::Metrics::Counter::AtomicType *tx_switched_chacha          = nullptr;
  ts::Metrics::Gauge::AtomicType   *tx_active                   = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_version            = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_cipher             = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_early_data         = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_record_size        = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_tunnel             = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_ulp_unavailable    = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_not_connected      = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_ulp_error          = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_tx_error           = nullptr;
  ts::Metrics::Counter::AtomicType *fallback_flush              = nullptr;
  ts::Metrics::Counter::AtomicType *switch_deferred             = nullptr;
  ts::Metrics::Counter::AtomicType *sni_disabled                = nullptr;
  ts::Metrics::Counter::AtomicType *peer_key_update             = nullptr;
  ts::Metrics::Counter::AtomicType *peer_key_update_requested   = nullptr;
  ts::Metrics::Counter::AtomicType *close_unexpected_bssl_write = nullptr;
  ts::Metrics::Counter::AtomicType *close_forced                = nullptr;
  ts::Metrics::Counter::AtomicType *close_notify_sent           = nullptr;
  ts::Metrics::Counter::AtomicType *close_notify_eagain         = nullptr;
  ts::Metrics::Counter::AtomicType *close_with_queue            = nullptr;
  ts::Metrics::Counter::AtomicType *record_flush                = nullptr;
  ts::Metrics::Counter::AtomicType *cork_tail_push              = nullptr;
  ts::Metrics::Counter::AtomicType *close_drain_deferred        = nullptr;
  ts::Metrics::Counter::AtomicType *close_drain_timeout_unsent  = nullptr;
  ts::Metrics::Counter::AtomicType *close_drain_timeout_unacked = nullptr;
  ts::Metrics::Counter::AtomicType *close_drain_overflow        = nullptr;
  ts::Metrics::Gauge::AtomicType   *close_drain_held            = nullptr;
  ts::Metrics::Gauge::AtomicType   *cap_ulp                     = nullptr;
  ts::Metrics::Gauge::AtomicType   *cap_tx13_aes128             = nullptr;
  ts::Metrics::Gauge::AtomicType   *cap_tx13_aes256             = nullptr;
  ts::Metrics::Gauge::AtomicType   *cap_tx13_chacha             = nullptr;
  ts::Metrics::Gauge::AtomicType   *cap_tx_rekey                = nullptr;
  ts::Metrics::Gauge::AtomicType   *cap_tx_max_payload          = nullptr;
  ts::Metrics::Gauge::AtomicType   *cap_cmsg_flush              = nullptr;
  ts::Metrics::Gauge::AtomicType   *cap_probed                  = nullptr;
};

extern Stats stats;

/// Register the metrics where ATS kTLS is built, publishing the last probe's capabilities; called once from
/// SSLInitializeStatistics().
void register_stats();

namespace detail
{
  /// Probes run so far.
  unsigned probe_count();
} // namespace detail
} // namespace ktls
