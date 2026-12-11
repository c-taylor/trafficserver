/** @file

  Http2PinLedger

  @par License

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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "tsutil/Metrics.h"

/// Source data a by-reference payload pins: identity, never dereferenced, and allocated size.
struct Http2PinnedData {
  const void *id   = nullptr;
  int64_t     size = 0;
};

/// The most slots a session's cap has, whatever its water mark: one more than at the default.
constexpr int64_t HTTP2_PIN_SLOTS_MAX = 4;

/// Distinct data that frames under @a water_mark can reference: the whole frames below it, the one at it, and a consumed tail,
/// at most HTTP2_PIN_SLOTS_MAX.
constexpr int64_t
http2_pin_slots(int64_t water_mark, int64_t full_frame)
{
  return std::min(water_mark / full_frame + 2, HTTP2_PIN_SLOTS_MAX);
}

/// Bytes a session may pin by reference, in allocated sizes: a fragment per slot, or four write buffer blocks if larger.
constexpr int64_t
http2_pin_cap(int64_t fragment_allocation, int64_t write_block_allocation, int64_t slots)
{
  return std::max(slots * fragment_allocation, 4 * write_block_allocation);
}

/// Whether a frame's payload is admitted by reference, or why it is copied.
enum class Http2PinAdmission {
  BY_REFERENCE,
  SESSION_CAP, ///< The session already pins data, and this payload would take it over its cap.
};

/// Source data a session's write buffer pins by reference, released as the buffer's reader consumes it.
class Http2PinLedger
{
public:
  /// Release data whose last referencing frame ends strictly before the consumed point; @a unread is the write buffer's unread
  /// bytes. A reader stays on a fully consumed block until the next has data, so data ending at the consumed point stays pinned.
  void
  release(int64_t unread)
  {
    while (_head < _entries.size() && _appended - _entries[_head].tail > static_cast<uint64_t>(unread)) {
      auto pin = _pins.find(_entries[_head].id);
      if (--pin->second.refs == 0) {
        _uncharge(pin->second.size);
        _pins.erase(pin);
      }
      ++_head;
    }
    // Compact once released entries are half the vector: amortized O(1) per entry.
    if (_head > 0 && 2 * _head >= _entries.size()) {
      _entries.erase(_entries.begin(), _entries.begin() + _head);
      _head = 0;
    }
  }

  /// Release everything, once the write buffer has dropped its blocks, and publish; bytes appended still count.
  void
  release_all()
  {
    _charged = 0;
    publish();
    _head = 0;
    _entries.clear();
    _pins.clear();
    // Free what a burst grew; keep enough for a typical pass.
    if (_entries.capacity() > RETAINED_ENTRIES) {
      std::vector<Entry>().swap(_entries);
    }
    if (_pins.bucket_count() > RETAINED_ENTRIES) {
      std::unordered_map<const void *, Pin>().swap(_pins);
    }
  }

  /// Charge @a payload (source data in payload order) for a frame of @a frame_len bytes to the session, for publish() to add to
  /// @a gauge, or charge nothing if it would exceed @a cap. Data already pinned costs nothing more. With nothing charged any
  /// payload is admitted, so a fragment the cache wrote larger than the cap is referenced on its own.
  template <typename Range>
  Http2PinAdmission
  admit(const Range &payload, int64_t frame_len, int64_t cap, ts::Metrics::AtomicType *gauge = nullptr)
  {
    int64_t cost = 0;
    for (auto it = payload.begin(); it != payload.end(); ++it) {
      const void *id = (*it).id;
      if (_pins.contains(id)) {
        continue;
      }
      // A payload spans a few blocks: charge data revisited within it once.
      bool seen = false;
      for (auto earlier = payload.begin(); earlier != it && !seen; ++earlier) {
        seen = (*earlier).id == id;
      }
      if (!seen) {
        cost += (*it).size;
      }
    }
    if (cost > 0) {
      if (_charged > 0 && _charged + cost > cap) {
        return Http2PinAdmission::SESSION_CAP;
      }
      // Charges stay with the gauge they started on until all are released and published.
      if (_gauge == nullptr) {
        _gauge = gauge;
      }
    }
    const uint64_t tail = _appended + frame_len;
    for (const Http2PinnedData &d : payload) {
      if (_head < _entries.size() && _entries.back().id == d.id) {
        _entries.back().tail = tail;
        continue;
      }
      _entries.push_back({d.id, tail});
      auto [pin, added] = _pins.try_emplace(d.id, Pin{d.size, 0});
      if (added) {
        _charged += d.size;
      }
      ++pin->second.refs;
    }
    return Http2PinAdmission::BY_REFERENCE;
  }

  /// Add the charge's change since the last call to the gauge in one update, or none if it has not changed: per-pin updates
  /// contend on the cache lines the per-thread gauges share. Once nothing is charged, the next charge may take another gauge.
  void
  publish()
  {
    if (const int64_t delta = _charged - _published; delta != 0 && _gauge != nullptr) {
      if (delta > 0) {
        _gauge->increment(delta);
      } else {
        _gauge->decrement(-delta);
      }
    }
    _published = _charged;
    if (_published == 0) {
      _gauge = nullptr;
    }
  }

  /// Count @a len bytes appended to the write buffer, by reference or not.
  void
  appended(int64_t len)
  {
    if (len > 0) {
      _appended += len;
    }
  }

  /// Bytes appended to the write buffer.
  uint64_t
  appended() const
  {
    return _appended;
  }

  /// Bytes of distinct data pinned.
  int64_t
  charged() const
  {
    return _charged;
  }

  /// Distinct data pinned.
  size_t
  pinned() const
  {
    return _pins.size();
  }

  /// Runs of frames referencing the same data, awaiting release.
  size_t
  size() const
  {
    return _entries.size() - _head;
  }

  /// Release everything, free the storage and restart the byte count; sessions whose allocator skips destructors call this.
  void
  reset()
  {
    release_all();
    std::vector<Entry>().swap(_entries);
    std::unordered_map<const void *, Pin>().swap(_pins);
    _appended = 0;
  }

private:
  struct Entry {
    const void *id;
    uint64_t    tail; ///< Bytes appended up to the end of the last frame in the run.
  };
  struct Pin {
    int64_t  size;
    uint32_t refs; ///< Entries referencing the data.
  };

  static constexpr size_t RETAINED_ENTRIES = 64;

  void
  _uncharge(int64_t size)
  {
    _charged -= size;
  }

  // Not std::deque: libstdc++'s allocates when empty, which reset() could not free.
  std::vector<Entry>                    _entries;
  size_t                                _head = 0; ///< First entry not yet released.
  std::unordered_map<const void *, Pin> _pins;
  int64_t                               _charged   = 0;
  int64_t                               _published = 0; ///< The part of _charged counted in _gauge.
  uint64_t                              _appended  = 0;
  ts::Metrics::AtomicType              *_gauge     = nullptr; ///< The gauge publish() counts _charged in.
};
