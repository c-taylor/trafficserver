/** @file

    Unit tests for Http2PinLedger and Http2PayloadData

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

#include <string>
#include <string_view>
#include <vector>

#include "proxy/http2/Http2Frame.h"
#include "proxy/http2/Http2PinLedger.h"
#include "records/RecordsConfig.h"
#include "tscore/ink_assert.h"

namespace
{
constexpr int64_t KiB = 1024;
constexpr int64_t MiB = 1024 * KiB;
int64_t
record_default(std::string_view name)
{
  const RecordElement *record = GetRecordElementByName(name);
  ink_release_assert(record != nullptr);
  return std::stoll(record->value);
}

const int64_t TARGET_FRAGMENT_SIZE    = record_default("proxy.config.cache.target_fragment_size");
const int64_t WRITE_BUFFER_BLOCK_SIZE = record_default("proxy.config.http2.write_buffer_block_size");
const int64_t WATER_MARK              = record_default("proxy.config.http2.default_buffer_water_mark");
// HTTP2_FRAME_HEADER_LEN plus a full 16 KiB payload.
constexpr int64_t FULL_FRAME = HTTP2_FRAME_HEADER_LEN + HTTP2_MAX_DATA_PAYLOAD;
static_assert(FULL_FRAME == 9 + 16 * KiB);

// Distinct identities for fake source data.
char ids[256];

std::vector<Http2PinnedData>
data(std::initializer_list<int> which, int64_t size = MiB)
{
  std::vector<Http2PinnedData> out;
  for (int i : which) {
    out.push_back({&ids[i], size});
  }
  return out;
}

// One frame: charge, then append its bytes and publish as xmit() does.
bool
xmit(Http2PinLedger &ledger, const std::vector<Http2PinnedData> &payload, int64_t frame_len, int64_t cap,
     ts::Metrics::AtomicType *gauge = nullptr)
{
  const bool by_reference = ledger.admit(payload, frame_len, cap, gauge) == Http2PinAdmission::BY_REFERENCE;
  ledger.appended(frame_len);
  ledger.publish();
  return by_reference;
}

std::vector<Http2PinnedData>
collect(const Http2PayloadData &payload)
{
  std::vector<Http2PinnedData> out;
  for (const Http2PinnedData &d : payload) {
    out.push_back(d);
  }
  return out;
}

void
fill(MIOBuffer *buf, int64_t len)
{
  for (int64_t i = 0; i < len; ++i) {
    uint8_t c = static_cast<uint8_t>(i);
    buf->write(&c, 1);
  }
}

// The first block with data, past the empty block a new MIOBuffer starts with.
IOBufferBlock *
first_data_block(IOBufferReader *r)
{
  IOBufferBlock *b = r->get_current_block();
  while (b != nullptr && b->read_avail() == 0) {
    b = b->next.get();
  }
  return b;
}

// The cap a session takes at the record defaults, as _start_pin_cap() computes it.
int64_t
default_pin_cap()
{
  return http2_pin_cap(http2_buffer_allocation(TARGET_FRAGMENT_SIZE + TARGET_FRAGMENT_SIZE / 4),
                       http2_buffer_allocation(WRITE_BUFFER_BLOCK_SIZE), http2_pin_slots(WATER_MARK, FULL_FRAME));
}
} // namespace

TEST_CASE("http2_pin_slots", "[http2][Http2PinLedger]")
{
  // The minimum water mark admits no whole frame below it: the frame at it and a consumed tail.
  CHECK(http2_pin_slots(1024, FULL_FRAME) == 2);
  // Default: one whole frame below it.
  CHECK(http2_pin_slots(WATER_MARK, FULL_FRAME) == 3);
  CHECK(http2_pin_slots(64 * KiB, FULL_FRAME) == HTTP2_PIN_SLOTS_MAX);
  // Larger water marks, as sni.yaml's http2_buffer_water_mark can set, stay at the maximum.
  CHECK(http2_pin_slots(48 * KiB, FULL_FRAME) == 4);
  CHECK(http2_pin_slots(1024 * KiB, FULL_FRAME) == HTTP2_PIN_SLOTS_MAX);
  // A water mark of exactly one frame admits it whole.
  CHECK(http2_pin_slots(FULL_FRAME, FULL_FRAME) == 3);
  CHECK(http2_pin_slots(FULL_FRAME - 1, FULL_FRAME) == 2);
}

TEST_CASE("http2_pin_cap", "[http2][Http2PinLedger]")
{
  const int64_t fragment = http2_buffer_allocation(TARGET_FRAGMENT_SIZE + TARGET_FRAGMENT_SIZE / 4);
  const int64_t block    = http2_buffer_allocation(WRITE_BUFFER_BLOCK_SIZE);
  // Defaults: a slot is the 2 MiB class a fragment just over 1 MiB reads into; three slots under a 32 KiB water mark.
  CHECK(fragment == 2 * MiB);
  CHECK(http2_pin_cap(fragment, block, 3) == 6 * MiB);
  CHECK(default_pin_cap() == 6 * MiB);
  // Two slots at the minimum water mark.
  CHECK(http2_pin_cap(fragment, block, http2_pin_slots(1024, FULL_FRAME)) == 4 * MiB);
  // Four write blocks if larger.
  CHECK(http2_pin_cap(fragment, 4 * MiB, 3) == 16 * MiB);
  CHECK(http2_pin_cap(64 * KiB, 16 * KiB, 2) == 128 * KiB);
}

TEST_CASE("http2_buffer_allocation", "[http2][Http2PinLedger]")
{
  // A fragment's data lands in the power-of-two size class at or above its length.
  CHECK(http2_buffer_allocation(MiB) == index_to_buffer_size(BUFFER_SIZE_INDEX_1M));
  CHECK(http2_buffer_allocation(MiB + 1) == index_to_buffer_size(BUFFER_SIZE_INDEX_2M));
  CHECK(http2_buffer_allocation(64 * KiB) == index_to_buffer_size(BUFFER_SIZE_INDEX_64K));
  CHECK(http2_buffer_allocation(100000) == index_to_buffer_size(BUFFER_SIZE_INDEX_128K));
  // Above the largest class, an exact xmalloc.
  const int64_t over = BUFFER_SIZE_FOR_INDEX(MAX_BUFFER_SIZE_INDEX) + 1;
  CHECK(http2_buffer_allocation(over) == over);
}

TEST_CASE("Http2PinLedger", "[http2][Http2PinLedger]")
{
  Http2PinLedger ledger;
  const int64_t  cap = 2 * MiB;

  SECTION("1-byte frames over distinct data: charged up to the cap, then copied")
  {
    CHECK(xmit(ledger, data({0}), 10, cap));
    CHECK(xmit(ledger, data({1}), 10, cap));
    CHECK(ledger.charged() == 2 * MiB);
    CHECK_FALSE(xmit(ledger, data({2}), 10, cap));
    CHECK_FALSE(xmit(ledger, data({3}), 10, cap));
    CHECK(ledger.charged() == 2 * MiB);
    CHECK(ledger.size() == 2);
  }

  SECTION("many streams each on its own fragment: admitted up to the cap, the rest copied")
  {
    const int64_t fragment = http2_buffer_allocation(TARGET_FRAGMENT_SIZE);
    const int64_t pin_cap  = default_pin_cap();
    const int     streams  = static_cast<int>(sizeof(ids));
    int           admitted = 0;
    int           copied   = 0;
    for (int i = 0; i < streams; ++i) {
      const Http2PinAdmission admission = ledger.admit(data({i}, fragment), FULL_FRAME, pin_cap);
      ledger.appended(FULL_FRAME);
      if (admission == Http2PinAdmission::BY_REFERENCE) {
        ++admitted;
      } else {
        CHECK(admission == Http2PinAdmission::SESSION_CAP);
        ++copied;
      }
    }
    CHECK(ledger.charged() <= pin_cap);
    CHECK(admitted == pin_cap / fragment);
    CHECK(copied == streams - admitted);
  }

  SECTION("consecutive frames sharing one data are charged once")
  {
    for (int i = 0; i < 100; ++i) {
      REQUIRE(xmit(ledger, data({0}), FULL_FRAME, cap));
    }
    CHECK(ledger.charged() == MiB);
    CHECK(ledger.size() == 1);
    // At the cap, more of the last data still costs nothing.
    REQUIRE(xmit(ledger, data({0, 1}), FULL_FRAME, cap));
    CHECK(ledger.charged() == 2 * MiB);
    CHECK(xmit(ledger, data({1}), FULL_FRAME, cap));
    CHECK_FALSE(xmit(ledger, data({1, 2}), FULL_FRAME, cap));
    CHECK(ledger.charged() == 2 * MiB);
  }

  SECTION("interleaved streams are charged once per distinct data")
  {
    // Two cache hits alternating frames, each on its own 1 MiB fragment.
    for (int i = 0; i < 4; ++i) {
      REQUIRE(xmit(ledger, data({0}), FULL_FRAME, cap));
      REQUIRE(xmit(ledger, data({1}), FULL_FRAME, cap));
    }
    CHECK(ledger.charged() == 2 * MiB);
    CHECK(ledger.pinned() == 2);
    CHECK(ledger.size() == 8);
    CHECK_FALSE(xmit(ledger, data({2}), FULL_FRAME, cap));
    // Released only once the reader is past the last frame referencing the data: 9 frames unread.
    ledger.release(8 * FULL_FRAME);
    CHECK(ledger.charged() == 2 * MiB);
    // The last frames on data 0 and 1, then the copy, unread.
    ledger.release(3 * FULL_FRAME);
    CHECK(ledger.charged() == 2 * MiB);
    // The last frame on data 0 ends at the consumed point: still pinned.
    ledger.release(2 * FULL_FRAME);
    CHECK(ledger.charged() == 2 * MiB);
    ledger.release(FULL_FRAME);
    CHECK(ledger.charged() == MiB);
    CHECK(ledger.pinned() == 1);
    ledger.release(0);
    CHECK(ledger.charged() == 0);
    CHECK(ledger.pinned() == 0);
  }

  SECTION("a frame spanning data shared with the last frame is charged only for the rest")
  {
    REQUIRE(xmit(ledger, data({0}), 100, cap));
    REQUIRE(xmit(ledger, data({0, 1}), 100, cap));
    CHECK(ledger.charged() == 2 * MiB);
    CHECK(ledger.size() == 2);
  }

  SECTION("a payload revisiting earlier data is charged once, with an entry per visit")
  {
    // {A, B, A}: two entries for A, one charge.
    REQUIRE(xmit(ledger, data({0, 1, 0}), 100, cap));
    CHECK(ledger.charged() == 2 * MiB);
    CHECK(ledger.pinned() == 2);
    CHECK(ledger.size() == 3);
    REQUIRE(xmit(ledger, data({2}, 1), 100, cap + 1));
    // Past the first frame: a and B released together, the frame's last entry being A.
    ledger.release(99);
    CHECK(ledger.charged() == 1);
    CHECK(ledger.pinned() == 1);
  }

  SECTION("zero-size data is admitted and charges nothing")
  {
    REQUIRE(xmit(ledger, data({0}), 10, cap));
    REQUIRE(xmit(ledger, data({1}), 10, cap));
    CHECK(xmit(ledger, data({2}, 0), 10, cap));
    CHECK(ledger.charged() == 2 * MiB);
    CHECK(ledger.pinned() == 3);
  }

  SECTION("a frame over the cap on its own is admitted when nothing is pinned, and the next distinct data is copied")
  {
    REQUIRE(xmit(ledger, data({0}, 4 * MiB), 100, cap));
    CHECK(ledger.charged() == 4 * MiB);
    // More of the same data costs nothing.
    CHECK(xmit(ledger, data({0}, 4 * MiB), 100, cap));
    CHECK_FALSE(xmit(ledger, data({1}), 100, cap));
    CHECK(ledger.charged() == 4 * MiB);
    // The reader is past both frames on data 0: released, so data 1 fits.
    ledger.release(0);
    CHECK(ledger.charged() == 0);
    CHECK(xmit(ledger, data({1}), 100, cap));
  }

  SECTION("a frame spanning into data that takes the charge over the cap is copied")
  {
    // The second data is a 2 MiB buffer.
    REQUIRE(xmit(ledger, data({0}), FULL_FRAME, cap));
    std::vector<Http2PinnedData> payload = data({0});
    payload.push_back({&ids[1], 2 * MiB});
    CHECK_FALSE(xmit(ledger, payload, FULL_FRAME, cap));
    CHECK(ledger.charged() == MiB);
  }

  SECTION("frames without payload are always by reference and charge nothing")
  {
    REQUIRE(xmit(ledger, data({0}), 10, cap));
    REQUIRE(xmit(ledger, data({1}), 10, cap));
    CHECK(xmit(ledger, {}, 9, cap));
    CHECK(ledger.charged() == 2 * MiB);
  }

  SECTION("release as the reader moves past each frame")
  {
    // 10 and 20 bytes by reference, then 30 copied: 60 unread.
    REQUIRE(xmit(ledger, data({0}), 10, cap));
    REQUIRE(xmit(ledger, data({1}), 20, cap));
    REQUIRE_FALSE(xmit(ledger, data({2}), 30, cap));
    ledger.release(60);
    ledger.release(50);
    CHECK(ledger.size() == 2);
    ledger.release(49);
    CHECK(ledger.size() == 1);
    CHECK(ledger.charged() == MiB);
    // Now data 2 fits.
    REQUIRE(xmit(ledger, data({2}), 10, cap));
    ledger.release(40);
    CHECK(ledger.size() == 2);
    ledger.release(39);
    CHECK(ledger.size() == 1);
    // The last frame ends at the consumed point.
    ledger.release(0);
    CHECK(ledger.size() == 1);
    CHECK(ledger.charged() == MiB);
    ledger.release_all();
    CHECK(ledger.size() == 0);
    CHECK(ledger.charged() == 0);
  }

  SECTION("shared data is held until the reader is past its last frame")
  {
    REQUIRE(xmit(ledger, data({0}), 100, cap));
    REQUIRE(xmit(ledger, data({0}), 100, cap));
    ledger.release(99);
    CHECK(ledger.charged() == MiB);
    ledger.release_all();
    CHECK(ledger.charged() == 0);
    // Released data is charged again.
    REQUIRE(xmit(ledger, data({0}), 100, cap));
    CHECK(ledger.charged() == MiB);
  }

  SECTION("release_all keeps the byte count")
  {
    REQUIRE(xmit(ledger, data({0}), 100, cap));
    ledger.release_all();
    CHECK(ledger.appended() == 100);
    // A frame after release_all is released by offset as before.
    REQUIRE(xmit(ledger, data({1}), 50, cap));
    ledger.release(50);
    CHECK(ledger.size() == 1);
    ledger.release(0);
    CHECK(ledger.size() == 1);
    REQUIRE(xmit(ledger, data({2}), 10, cap));
    ledger.release(9);
    CHECK(ledger.size() == 1);
    CHECK(ledger.charged() == MiB);
  }

  SECTION("reset")
  {
    REQUIRE(xmit(ledger, data({0}), 100, cap));
    ledger.reset();
    CHECK(ledger.charged() == 0);
    CHECK(ledger.size() == 0);
    CHECK(ledger.appended() == 0);
    REQUIRE(xmit(ledger, data({0}), 100, cap));
    ledger.release(100);
    CHECK(ledger.size() == 1);
  }

  SECTION("release stays in order across compaction")
  {
    // Three data in turn, the last frame and one byte before it unread after each: compacted many times.
    for (int i = 0; i < 300; ++i) {
      REQUIRE(xmit(ledger, data({i % 3}), 10, 3 * MiB));
      ledger.release(i == 0 ? 10 : 11);
      REQUIRE(ledger.size() == static_cast<size_t>(std::min(i + 1, 2)));
      REQUIRE(ledger.pinned() == ledger.size());
      REQUIRE(ledger.charged() == static_cast<int64_t>(ledger.size()) * MiB);
    }
    ledger.release(9);
    CHECK(ledger.size() == 1);
    CHECK(ledger.pinned() == 1);
    ledger.release_all();
    CHECK(ledger.size() == 0);
    CHECK(ledger.charged() == 0);
  }
}

TEST_CASE("Http2PinLedger multiplexed bulk", "[http2][Http2PinLedger]")
{
  // A cached 1 MiB object is one doc just over 1 MiB: a 2 MiB buffer.
  const int64_t doc = http2_buffer_allocation(MiB + 1);
  const int64_t cap = default_pin_cap();
  REQUIRE(doc == 2 * MiB);
  Http2PinLedger ledger;
  uint64_t       written = 0;
  // As _write_by_reference(): release what the VC has written, then admit a full frame of @a stream's object.
  auto send = [&](int stream) {
    ledger.release(static_cast<int64_t>(ledger.appended() - written));
    return xmit(ledger, data({stream}, doc), FULL_FRAME, cap);
  };

  SECTION("each stream's pass drains before the next stream's")
  {
    // send_data_frames(): two full frames pass the water mark; the VC writes both, the reader holding the last.
    for (int pass = 0; pass < 16; ++pass) {
      CHECK(send(pass % 8));
      CHECK(send(pass % 8));
      written = ledger.appended();
      CHECK(ledger.charged() <= cap);
    }
  }

  SECTION("a pass starts on a held tail and another stream's unwritten frame")
  {
    REQUIRE(send(0));
    REQUIRE(send(0));
    // 16392 unread: stream 1 fits one frame under the water mark.
    written = FULL_FRAME + 1;
    CHECK(send(1));
    // Written exactly to the end of stream 0's frames: held, as the reader sits on its last block.
    written = 2 * FULL_FRAME;
    CHECK(send(2));
    CHECK(ledger.pinned() == 3);
    CHECK(ledger.charged() == 3 * doc);
    CHECK(ledger.charged() <= cap);
  }

  SECTION("tiny frames over distinct objects are admitted up to the cap, the rest copied")
  {
    int admitted = 0;
    for (int stream = 0; stream < 16; ++stream) {
      admitted += xmit(ledger, data({stream}, doc), HTTP2_FRAME_HEADER_LEN + 1, cap) ? 1 : 0;
    }
    // One per slot.
    CHECK(admitted == 3);
    CHECK(ledger.charged() == 3 * doc);
  }
}

TEST_CASE("Http2PinLedger gauge", "[http2][Http2PinLedger]")
{
  ts::Metrics::AtomicType pinned;
  ts::Metrics::AtomicType other;
  const int64_t           cap = 2 * MiB;
  Http2PinLedger          a;
  Http2PinLedger          b;

  SECTION("sessions add to and release from the gauge")
  {
    REQUIRE(xmit(a, data({0}), 10, cap, &pinned));
    REQUIRE(xmit(b, data({1}), 10, cap, &pinned));
    REQUIRE(xmit(b, data({2}), 10, cap, &pinned));
    CHECK(pinned.load() == 3 * MiB);
    // Refused: nothing charged.
    CHECK_FALSE(xmit(b, data({3}), 10, cap, &pinned));
    CHECK(pinned.load() == 3 * MiB);
    a.release(0);
    CHECK(pinned.load() == 3 * MiB);
    a.release_all();
    CHECK(pinned.load() == 2 * MiB);
    b.reset();
    CHECK(pinned.load() == 0);
    // A reset ledger releases nothing more.
    b.reset();
    CHECK(pinned.load() == 0);
  }

  SECTION("a session keeps charging the gauge it started on until all is released")
  {
    REQUIRE(xmit(a, data({0}), 10, cap, &pinned));
    REQUIRE(xmit(a, data({1}), 10, cap, &other));
    CHECK(pinned.load() == 2 * MiB);
    CHECK(other.load() == 0);
    a.release_all();
    CHECK(pinned.load() == 0);
    REQUIRE(xmit(a, data({2}), 10, cap, &other));
    CHECK(pinned.load() == 0);
    CHECK(other.load() == MiB);
    a.reset();
    CHECK(other.load() == 0);
  }
}

TEST_CASE("Http2PayloadData", "[http2][Http2PinLedger]")
{
  // 4 KiB source blocks.
  MIOBuffer      *src   = new_MIOBuffer(BUFFER_SIZE_INDEX_4K);
  IOBufferReader *src_r = src->alloc_reader();
  fill(src, 3 * 4096);

  IOBufferBlock      *b0 = first_data_block(src_r);
  const IOBufferData *d0 = b0->data.get();
  const IOBufferData *d1 = b0->next->data.get();
  const IOBufferData *d2 = b0->next->next->data.get();

  SECTION("spans each block the bytes lie in")
  {
    src_r->consume(4000);
    auto v = collect(Http2PayloadData(src_r, 4096 + 100));
    REQUIRE(v.size() == 3);
    CHECK(v[0].id == d0);
    CHECK(v[1].id == d1);
    CHECK(v[2].id == d2);
    CHECK(v[0].size == 4096);

    v = collect(Http2PayloadData(src_r, 96));
    REQUIRE(v.size() == 1);
    CHECK(v[0].id == d0);
  }

  SECTION("a reader at a block's end starts at the next")
  {
    src_r->consume(4096);
    auto v = collect(Http2PayloadData(src_r, 4096));
    REQUIRE(v.size() == 1);
    CHECK(v[0].id == d1);
  }

  SECTION("empty")
  {
    CHECK(collect(Http2PayloadData(src_r, 0)).empty());
    CHECK(collect(Http2PayloadData()).empty());
  }

  SECTION("DATA frames, written by reference, release as the write buffer drains")
  {
    // An origin session's write buffer: 256 KiB default blocks.
    MIOBuffer             *wb    = new_MIOBuffer(BUFFER_SIZE_INDEX_256K);
    IOBufferReader        *wb_r  = wb->alloc_reader();
    Http2FrameHeaderArena *arena = new Http2FrameHeaderArena(BUFFER_SIZE_INDEX_4K);
    Http2PinLedger         ledger;
    const int64_t          cap      = 2 * 4096;
    int64_t                consumed = 0;

    // Unread bytes as the session counts them: appended less consumed (the write VIO's ndone).
    auto release = [&]() {
      REQUIRE(static_cast<int64_t>(ledger.appended()) - consumed == wb_r->read_avail());
      ledger.release(static_cast<int64_t>(ledger.appended()) - consumed);
    };
    auto consume = [&](int64_t n) {
      wb_r->consume(n);
      consumed += n;
    };
    auto send = [&](uint32_t len) {
      release();
      Http2DataFrame frame(1, 0, src_r, len);
      const bool     by_reference = ledger.admit(frame.payload_data(), frame.length(), cap) == Http2PinAdmission::BY_REFERENCE;
      const int64_t  written      = by_reference ? frame.write_by_reference(wb, *arena) : frame.write_sized(wb, *arena);
      CHECK(written == frame.length());
      ledger.appended(written);
      return by_reference;
    };

    CHECK(send(2000));       // d0
    CHECK(send(2096));       // d0 to its end
    CHECK(send(1));          // d1
    CHECK_FALSE(send(4096)); // d1 and d2: over the cap, copied
    CHECK(ledger.charged() == 2 * 4096);
    // The 4105-byte copy after a clone gets a block sized to it, not a 256 KiB one.
    CHECK(wb->_writer->block_size() == index_to_buffer_size(BUFFER_SIZE_INDEX_8K));
    // The first frame consumed: d0 is still held by the second.
    consume(HTTP2_FRAME_HEADER_LEN + 2000);
    release();
    CHECK(ledger.charged() == 2 * 4096);
    // The second frame consumed: it ends at the consumed point, so d0 stays pinned.
    consume(HTTP2_FRAME_HEADER_LEN + 2096);
    release();
    CHECK(ledger.charged() == 2 * 4096);
    // One byte further: d0 released.
    consume(1);
    release();
    CHECK(ledger.charged() == 4096);
    CHECK(ledger.size() == 1);
    consume(wb_r->read_avail());
    release();
    CHECK(ledger.charged() == 0);

    delete arena;
    free_MIOBuffer(wb);
  }

  SECTION("a frame ending at the consumed point stays charged")
  {
    MIOBuffer             *wb    = new_MIOBuffer(BUFFER_SIZE_INDEX_256K);
    IOBufferReader        *wb_r  = wb->alloc_reader();
    Http2FrameHeaderArena *arena = new Http2FrameHeaderArena(BUFFER_SIZE_INDEX_4K);
    Http2PinLedger         ledger;
    const int64_t          cap      = 2 * 4096;
    int64_t                consumed = 0;

    auto send = [&](uint32_t len) {
      Http2DataFrame frame(1, 0, src_r, len);
      REQUIRE(ledger.admit(frame.payload_data(), frame.length(), cap) == Http2PinAdmission::BY_REFERENCE);
      ledger.appended(frame.write_by_reference(wb, *arena));
    };

    send(4096); // All of d0
    // The peer reads exactly the first frame, then stalls.
    wb_r->consume(HTTP2_FRAME_HEADER_LEN + 4096);
    consumed += HTTP2_FRAME_HEADER_LEN + 4096;
    send(100); // d1, appended after the consume
    // The reader still holds d0's clone, so d0 must stay charged.
    REQUIRE(wb_r->get_current_block()->data.get() == d0);
    ledger.release(static_cast<int64_t>(ledger.appended()) - consumed);
    CHECK(ledger.charged() == 2 * 4096);
    CHECK(ledger.pinned() == 2);

    // Drained: d0 released, d1 ends at the consumed point.
    wb_r->consume(wb_r->read_avail());
    consumed = static_cast<int64_t>(ledger.appended());
    ledger.release(0);
    CHECK(ledger.charged() == 4096);
    // The writer is a clone: dropping it resets the reader, so nothing is pinned.
    REQUIRE(http2_release_drained(wb, wb_r));
    CHECK(wb_r->get_current_block() == nullptr);
    ledger.release_all();
    CHECK(ledger.charged() == 0);

    delete arena;
    free_MIOBuffer(wb);
  }

  free_MIOBuffer(src);
}

TEST_CASE("Http2PinLedger gauge: one update per pass, back to zero once drained", "[http2][Http2PinLedger]")
{
  ts::Metrics::AtomicType pinned;
  const int64_t           cap = 8 * MiB;
  Http2PinLedger          ledger;

  // Charges reach the gauge at publish(), not per pin.
  REQUIRE(ledger.admit(data({0}), 100, cap, &pinned) == Http2PinAdmission::BY_REFERENCE);
  ledger.appended(100);
  REQUIRE(ledger.admit(data({1, 2}), 100, cap, &pinned) == Http2PinAdmission::BY_REFERENCE);
  ledger.appended(100);
  CHECK(pinned.load() == 0);
  ledger.publish();
  CHECK(pinned.load() == 3 * MiB);

  // A pass that releases data 0 and pins data 3 of the same size leaves the gauge as it was.
  ledger.release(50);
  REQUIRE(ledger.admit(data({3}), 100, cap, &pinned) == Http2PinAdmission::BY_REFERENCE);
  ledger.appended(100);
  CHECK(ledger.charged() == 3 * MiB);
  ledger.publish();
  CHECK(pinned.load() == 3 * MiB);

  // Data 2 again: pinned once, released with its last frame.
  REQUIRE(ledger.admit(data({2}), 100, cap, &pinned) == Http2PinAdmission::BY_REFERENCE);
  ledger.appended(100);
  ledger.publish();
  CHECK(pinned.load() == 3 * MiB);

  // The VC writes everything: the data the last frame ends on stays pinned until the drained write buffer is dropped.
  ledger.release(0);
  ledger.publish();
  CHECK(pinned.load() == MiB);
  ledger.release_all();
  CHECK(ledger.charged() == 0);
  CHECK(pinned.load() == 0);
  // Nothing left to publish.
  ledger.publish();
  CHECK(pinned.load() == 0);
}

TEST_CASE("Http2 write_data_by_reference_min_size default and range", "[http2][Http2PinLedger]")
{
  // One default DATA frame, which is also one TLS record.
  CHECK(record_default("proxy.config.http2.write_data_by_reference_min_size") == HTTP2_MAX_FRAME_SIZE);
  CHECK(Http2::write_data_by_reference_min_size == HTTP2_MAX_FRAME_SIZE);
  // ATS sends no DATA frame longer than HTTP2_MAX_FRAME_SIZE, so a larger minimum would copy every frame.
  const RecordElement *record = GetRecordElementByName("proxy.config.http2.write_data_by_reference_min_size");
  REQUIRE(record != nullptr);
  const std::string_view range{record->regex};
  const auto             dash = range.rfind('-');
  REQUIRE((range.front() == '[' && range.back() == ']' && dash != std::string_view::npos));
  CHECK(std::stoll(std::string{range.substr(dash + 1, range.size() - dash - 2)}) == HTTP2_MAX_FRAME_SIZE);
}
