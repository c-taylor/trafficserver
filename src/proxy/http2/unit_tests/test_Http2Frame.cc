/** @file

    Unit tests for Http2Frame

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
#include <string>

#include "proxy/http2/Http2CommonSession.h"
#include "proxy/http2/Http2Frame.h"

TEST_CASE("Http2Frame", "[http2][Http2Frame]")
{
  MIOBuffer      *miob   = new_MIOBuffer(BUFFER_SIZE_INDEX_32K);
  IOBufferReader *miob_r = miob->alloc_reader();

  SECTION("PUSH_PROMISE")
  {
    Http2StreamId    id    = 1;
    uint8_t          flags = HTTP2_FLAGS_PUSH_PROMISE_END_HEADERS;
    Http2PushPromise pp{0, 2};
    uint8_t          hdr_block[]   = {0xbe, 0xef, 0xbe, 0xef, 0xbe, 0xef, 0xbe, 0xef, 0xbe, 0xef};
    uint8_t          hdr_block_len = sizeof(hdr_block);

    Http2PushPromiseFrame frame(id, flags, pp, hdr_block, hdr_block_len);
    int64_t               written = frame.write_to(miob);

    REQUIRE(written > 0);
    CHECK(written == static_cast<int64_t>(HTTP2_FRAME_HEADER_LEN + sizeof(Http2StreamId) + hdr_block_len));
    CHECK(written == miob_r->read_avail());

    uint8_t buf[32] = {0};

    REQUIRE(written <= static_cast<int64_t>(sizeof(buf)));

    size_t const frame_len = written > 0 ? std::min(static_cast<size_t>(written), sizeof(buf)) : 0;
    int64_t      read      = miob_r->read(buf, static_cast<int64_t>(frame_len));

    CHECK(read == written);

    uint8_t expected[] = {
      0x00, 0x00, 0x0e,                                          ///< Length
      0x05,                                                      ///< Type
      0x04,                                                      ///< Flags
      0x00, 0x00, 0x00, 0x01,                                    ///< Stream Identifier (31)
      0x00, 0x00, 0x00, 0x02,                                    ///< Promised Stream ID
      0xbe, 0xef, 0xbe, 0xef, 0xbe, 0xef, 0xbe, 0xef, 0xbe, 0xef ///< Header Block Fragment
    };

    REQUIRE(frame_len == sizeof(expected));
    CHECK(memcmp(buf, expected, frame_len) == 0);
  }

  free_MIOBuffer(miob);
}

namespace
{
// Fill @a buf with @a len bytes of a recognisable pattern, starting at @a seed.
void
fill_pattern(MIOBuffer *buf, int64_t len, uint8_t seed = 0)
{
  for (int64_t i = 0; i < len; ++i) {
    uint8_t c = static_cast<uint8_t>(seed + i * 7);
    buf->write(&c, 1);
  }
}

// Skip the empty block a new MIOBuffer starts with.
IOBufferBlock *
skip_empty(IOBufferBlock *b)
{
  while (b != nullptr && b->read_avail() == 0) {
    b = b->next.get();
  }
  return b;
}

std::string
drain(IOBufferReader *r)
{
  std::string out(r->read_avail(), '\0');
  r->read(out.data(), out.size());
  return out;
}
} // namespace

TEST_CASE("Http2DataFrame by-reference minimum payload", "[http2][Http2Frame]")
{
  MIOBuffer      *src = new_MIOBuffer(BUFFER_SIZE_INDEX_4K);
  IOBufferReader *r   = src->alloc_reader();
  // The 9-byte header does not count: a payload one byte short of the minimum is copied, one at it goes by reference.
  for (int64_t min_size : {int64_t{4096}, static_cast<int64_t>(HTTP2_MAX_FRAME_SIZE)}) {
    INFO("min_size=" << min_size);
    Http2DataFrame below(1, 0, r, min_size - 1);
    Http2DataFrame at(1, 0, r, min_size);
    CHECK(below.payload_length() == min_size - 1);
    CHECK(below.length() >= min_size);
    CHECK_FALSE(http2_payload_by_reference(below, min_size));
    CHECK(at.payload_length() == min_size);
    CHECK(http2_payload_by_reference(at, min_size));
  }
  free_MIOBuffer(src);
}

TEST_CASE("Http2DataFrame by reference", "[http2][Http2Frame]")
{
  // Small source blocks, so payloads span several.
  MIOBuffer      *src     = new_MIOBuffer(BUFFER_SIZE_INDEX_4K);
  IOBufferReader *src_cpy = src->alloc_reader();
  IOBufferReader *src_ref = src->alloc_reader();

  MIOBuffer             *copy_buf = new_MIOBuffer(BUFFER_SIZE_INDEX_4K);
  IOBufferReader        *copy_r   = copy_buf->alloc_reader();
  MIOBuffer             *ref_buf  = new_MIOBuffer(BUFFER_SIZE_INDEX_4K);
  IOBufferReader        *ref_r    = ref_buf->alloc_reader();
  Http2FrameHeaderArena *arena    = new Http2FrameHeaderArena(BUFFER_SIZE_INDEX_4K);

  SECTION("output is byte-identical to the copy path")
  {
    // Start mid-block.
    fill_pattern(src, 3 * 4096 + 1000);
    src_cpy->consume(100);
    src_ref->consume(100);

    // 13188 bytes: three blocks, one byte, empty, then the remainder with END_STREAM.
    const uint32_t lens[]  = {8192, 1, 0, 4103, 892};
    const uint8_t  flags[] = {0, 0, 0, 0, HTTP2_FLAGS_DATA_END_STREAM};
    int64_t        total   = 0;
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); ++i) {
      REQUIRE(lens[i] <= src_cpy->read_avail());
      Http2DataFrame copy_frame(1, flags[i], src_cpy, lens[i]);
      Http2DataFrame ref_frame(1, flags[i], src_ref, lens[i]);
      int64_t        copy_len = copy_frame.write_to(copy_buf);
      int64_t        ref_len  = ref_frame.write_by_reference(ref_buf, *arena);
      CHECK(copy_len == static_cast<int64_t>(HTTP2_FRAME_HEADER_LEN + lens[i]));
      CHECK(ref_len == copy_len);
      total += copy_len;
    }
    CHECK(src_cpy->read_avail() == 0);
    CHECK(src_ref->read_avail() == 0);
    REQUIRE(copy_r->read_avail() == total);
    REQUIRE(ref_r->read_avail() == total);
    CHECK(drain(ref_r) == drain(copy_r));
  }

  SECTION("payload blocks share the source IOBufferData")
  {
    fill_pattern(src, 1000);
    const IOBufferData *src_data = src_ref->get_current_block()->data.get();

    Http2DataFrame frame(3, 0, src_ref, 1000);
    REQUIRE(frame.write_by_reference(ref_buf, *arena) == static_cast<int64_t>(HTTP2_FRAME_HEADER_LEN + 1000));
    CHECK(src_ref->read_avail() == 0);

    IOBufferBlock *hdr_block = skip_empty(ref_r->get_current_block());
    REQUIRE(hdr_block != nullptr);
    CHECK(hdr_block->read_avail() == static_cast<int64_t>(HTTP2_FRAME_HEADER_LEN));
    CHECK(hdr_block->data.get() == arena->data());

    IOBufferBlock *payload_block = hdr_block->next.get();
    REQUIRE(payload_block != nullptr);
    CHECK(payload_block->read_avail() == 1000);
    CHECK(payload_block->data.get() == src_data);
    // No write space into shared data.
    CHECK(payload_block->write_avail() == 0);

    // Appending to the source leaves the referenced bytes alone.
    std::string before(payload_block->start(), 1000);
    fill_pattern(src, 1000, 0x55);
    CHECK(std::string(payload_block->start(), 1000) == before);
    CHECK(payload_block->read_avail() == 1000);

    // The reference outlives the source buffer.
    free_MIOBuffer(src);
    src = nullptr;
    ref_r->consume(HTTP2_FRAME_HEADER_LEN);
    CHECK(drain(ref_r) == before);
  }

  SECTION("a control frame after a referenced payload starts an arena-sized block")
  {
    // The session's header index, and the malloc allocator's negative (xmalloc) one.
    for (int64_t index : {static_cast<int64_t>(HTTP2_HEADER_BUFFER_SIZE_INDEX), BUFFER_SIZE_INDEX_FOR_XMALLOC_SIZE(4096)}) {
      MIOBuffer            *big   = new_MIOBuffer(BUFFER_SIZE_INDEX_256K);
      IOBufferReader       *big_r = big->alloc_reader();
      Http2FrameHeaderArena sized(index);

      fill_pattern(src, 100);
      Http2DataFrame data(1, 0, src_ref, 100);
      data.write_by_reference(big, sized);
      Http2WindowUpdateFrame wu(0, 65535);
      REQUIRE(wu.write_by_reference(big, sized) == static_cast<int64_t>(HTTP2_FRAME_HEADER_LEN + HTTP2_WINDOW_UPDATE_LEN));

      IOBufferBlock *b = skip_empty(big_r->get_current_block()); // DATA header
      REQUIRE(b != nullptr);
      b = b->next.get(); // Payload clone
      REQUIRE(b != nullptr);
      b = b->next.get(); // WINDOW_UPDATE
      REQUIRE(b != nullptr);
      CHECK(b->read_avail() == static_cast<int64_t>(HTTP2_FRAME_HEADER_LEN + HTTP2_WINDOW_UPDATE_LEN));
      CHECK(b->block_size() == index_to_buffer_size(sized.size_index()));

      // A frame larger than the arena gets a block sized to it.
      fill_pattern(src, 100);
      Http2DataFrame data2(1, 0, src_ref, 100);
      data2.write_by_reference(big, sized);
      std::string       hdr_block(10000, 'h');
      Http2HeadersFrame headers(1, HTTP2_FLAGS_HEADERS_END_HEADERS, reinterpret_cast<uint8_t *>(hdr_block.data()),
                                hdr_block.size());
      const int64_t     headers_len = HTTP2_FRAME_HEADER_LEN + hdr_block.size();
      REQUIRE(headers.write_by_reference(big, sized) == headers_len);
      for (b = b->next.get(); b != nullptr && b->read_avail() != headers_len; b = b->next.get()) {}
      REQUIRE(b != nullptr);
      CHECK(b->block_size() == index_to_buffer_size(iobuffer_size_to_index(headers_len, MAX_BUFFER_SIZE_INDEX)));

      CHECK(drain(big_r).size() == static_cast<size_t>(2 * (HTTP2_FRAME_HEADER_LEN + 100) + HTTP2_FRAME_HEADER_LEN +
                                                       HTTP2_WINDOW_UPDATE_LEN + headers_len));
      free_MIOBuffer(big);
    }
  }

  delete arena;
  free_MIOBuffer(ref_buf);
  free_MIOBuffer(copy_buf);
  if (src) {
    free_MIOBuffer(src);
  }
}

TEST_CASE("Http2 frames mixing copy and reference", "[http2][Http2Frame]")
{
  MIOBuffer             *src     = new_MIOBuffer(BUFFER_SIZE_INDEX_4K);
  IOBufferReader        *src_cpy = src->alloc_reader();
  IOBufferReader        *src_mix = src->alloc_reader();
  MIOBuffer             *cpy     = new_MIOBuffer(BUFFER_SIZE_INDEX_256K);
  IOBufferReader        *cpy_r   = cpy->alloc_reader();
  MIOBuffer             *mix     = new_MIOBuffer(BUFFER_SIZE_INDEX_256K);
  IOBufferReader        *mix_r   = mix->alloc_reader();
  Http2FrameHeaderArena *arena   = new Http2FrameHeaderArena(BUFFER_SIZE_INDEX_4K);

  fill_pattern(src, 6 * 4096 + 77);

  SECTION("alternating write_to and write_by_reference matches pure copy")
  {
    // 24653 bytes, all of the source.
    const uint32_t lens[] = {5000, 4096, 1, 9000, 6000, 556};
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); ++i) {
      REQUIRE(lens[i] <= src_cpy->read_avail());
      Http2DataFrame copy_frame(1, 0, src_cpy, lens[i]);
      Http2DataFrame mix_frame(1, 0, src_mix, lens[i]);
      copy_frame.write_to(cpy);
      if (i % 2) {
        mix_frame.write_by_reference(mix, *arena);
      } else {
        mix_frame.write_to(mix);
      }
      Http2WindowUpdateFrame wu(0, 1000 + i);
      wu.write_to(cpy);
      if (i % 3) {
        wu.write_by_reference(mix, *arena);
      } else {
        wu.write_to(mix);
      }
    }
    CHECK(src_cpy->read_avail() == 0);
    CHECK(src_mix->read_avail() == 0);
    CHECK(drain(mix_r) == drain(cpy_r));
  }

  SECTION("writes after releasing a drained buffer")
  {
    // Not drained, or the last block has write space: kept.
    Http2DataFrame first(1, 0, src_mix, 3000);
    first.write_by_reference(mix, *arena);
    CHECK_FALSE(http2_release_drained(mix, mix_r));
    drain(mix_r);
    REQUIRE(http2_release_drained(mix, mix_r));
    CHECK(mix->_writer == nullptr);
    CHECK(mix_r->read_avail() == 0);

    Http2WindowUpdateFrame wu(0, 65535);
    Http2DataFrame         second(1, HTTP2_FLAGS_DATA_END_STREAM, src_mix, 4000);
    REQUIRE(wu.write_to(mix) == static_cast<int64_t>(HTTP2_FRAME_HEADER_LEN + HTTP2_WINDOW_UPDATE_LEN));
    REQUIRE(second.write_by_reference(mix, *arena) == static_cast<int64_t>(HTTP2_FRAME_HEADER_LEN + 4000));

    src_cpy->consume(3000);
    wu.write_to(cpy);
    Http2DataFrame expected(1, HTTP2_FLAGS_DATA_END_STREAM, src_cpy, 4000);
    expected.write_to(cpy);
    CHECK(drain(mix_r) == drain(cpy_r));

    // A copied tail keeps its write space, so the buffer is kept.
    wu.write_to(mix);
    drain(mix_r);
    CHECK_FALSE(http2_release_drained(mix, mix_r));
  }

  delete arena;
  free_MIOBuffer(mix);
  free_MIOBuffer(cpy);
  free_MIOBuffer(src);
}

TEST_CASE("Http2FrameHeaderArena", "[http2][Http2Frame]")
{
  // 128-byte arena: 14 headers per IOBufferData.
  Http2FrameHeaderArena arena(BUFFER_SIZE_INDEX_128);
  MIOBuffer            *buf      = new_MIOBuffer(BUFFER_SIZE_INDEX_4K);
  IOBufferReader       *r        = buf->alloc_reader();
  const int64_t         per_data = index_to_buffer_size(BUFFER_SIZE_INDEX_128) / HTTP2_FRAME_HEADER_LEN;

  CHECK(arena.data() == nullptr);

  std::string expected;
  uint8_t     hdr[HTTP2_FRAME_HEADER_LEN];

  SECTION("reuses one IOBufferData until it is full, then refills")
  {
    const IOBufferData *first = nullptr;
    for (int64_t i = 0; i < per_data + 1; ++i) {
      memset(hdr, static_cast<int>('a' + i), sizeof(hdr));
      arena.append(buf, hdr, sizeof(hdr));
      expected.append(reinterpret_cast<char *>(hdr), sizeof(hdr));
      if (i == 0) {
        first = arena.data();
        REQUIRE(first != nullptr);
      } else if (i < per_data) {
        CHECK(arena.data() == first);
      } else {
        CHECK(arena.data() != first);
      }
    }

    // One block per append; bytes from the first IOBufferData survive the refill.
    int64_t        blocks = 0;
    IOBufferBlock *b      = skip_empty(r->get_current_block());
    for (; b != nullptr; b = b->next.get()) {
      CHECK(b->read_avail() == static_cast<int64_t>(HTTP2_FRAME_HEADER_LEN));
      CHECK(b->write_avail() == 0);
      ++blocks;
    }
    CHECK(blocks == per_data + 1);
    CHECK(drain(r) == expected);
  }

  SECTION("clear drops only the arena's reference")
  {
    memset(hdr, 'z', sizeof(hdr));
    arena.append(buf, hdr, sizeof(hdr));
    arena.clear();
    CHECK(arena.data() == nullptr);
    CHECK(drain(r) == std::string(sizeof(hdr), 'z'));
  }

  free_MIOBuffer(buf);
}

TEST_CASE("HTTP/2 Frame Flags", "[http2]")
{
  const static struct {
    uint8_t ftype;
    uint8_t fflags;
    bool    valid;
  } http2_frame_flags_test_case[] = {
    {HTTP2_FRAME_TYPE_DATA,          0x00, true },
    {HTTP2_FRAME_TYPE_DATA,          0x01, true },
    {HTTP2_FRAME_TYPE_DATA,          0x02, false},
    {HTTP2_FRAME_TYPE_DATA,          0x04, false},
    {HTTP2_FRAME_TYPE_DATA,          0x08, true },
    {HTTP2_FRAME_TYPE_DATA,          0x10, false},
    {HTTP2_FRAME_TYPE_DATA,          0x20, false},
    {HTTP2_FRAME_TYPE_DATA,          0x40, false},
    {HTTP2_FRAME_TYPE_DATA,          0x80, false},
    {HTTP2_FRAME_TYPE_HEADERS,       0x00, true },
    {HTTP2_FRAME_TYPE_HEADERS,       0x01, true },
    {HTTP2_FRAME_TYPE_HEADERS,       0x02, false},
    {HTTP2_FRAME_TYPE_HEADERS,       0x04, true },
    {HTTP2_FRAME_TYPE_HEADERS,       0x08, true },
    {HTTP2_FRAME_TYPE_HEADERS,       0x10, false},
    {HTTP2_FRAME_TYPE_HEADERS,       0x20, true },
    {HTTP2_FRAME_TYPE_HEADERS,       0x40, false},
    {HTTP2_FRAME_TYPE_HEADERS,       0x80, false},
    {HTTP2_FRAME_TYPE_PRIORITY,      0x00, true },
    {HTTP2_FRAME_TYPE_PRIORITY,      0x01, false},
    {HTTP2_FRAME_TYPE_PRIORITY,      0x02, false},
    {HTTP2_FRAME_TYPE_PRIORITY,      0x04, false},
    {HTTP2_FRAME_TYPE_PRIORITY,      0x08, false},
    {HTTP2_FRAME_TYPE_PRIORITY,      0x10, false},
    {HTTP2_FRAME_TYPE_PRIORITY,      0x20, false},
    {HTTP2_FRAME_TYPE_PRIORITY,      0x40, false},
    {HTTP2_FRAME_TYPE_PRIORITY,      0x80, false},
    {HTTP2_FRAME_TYPE_RST_STREAM,    0x00, true },
    {HTTP2_FRAME_TYPE_RST_STREAM,    0x01, false},
    {HTTP2_FRAME_TYPE_RST_STREAM,    0x02, false},
    {HTTP2_FRAME_TYPE_RST_STREAM,    0x04, false},
    {HTTP2_FRAME_TYPE_RST_STREAM,    0x08, false},
    {HTTP2_FRAME_TYPE_RST_STREAM,    0x10, false},
    {HTTP2_FRAME_TYPE_RST_STREAM,    0x20, false},
    {HTTP2_FRAME_TYPE_RST_STREAM,    0x40, false},
    {HTTP2_FRAME_TYPE_RST_STREAM,    0x80, false},
    {HTTP2_FRAME_TYPE_SETTINGS,      0x00, true },
    {HTTP2_FRAME_TYPE_SETTINGS,      0x01, true },
    {HTTP2_FRAME_TYPE_SETTINGS,      0x02, false},
    {HTTP2_FRAME_TYPE_SETTINGS,      0x04, false},
    {HTTP2_FRAME_TYPE_SETTINGS,      0x08, false},
    {HTTP2_FRAME_TYPE_SETTINGS,      0x10, false},
    {HTTP2_FRAME_TYPE_SETTINGS,      0x20, false},
    {HTTP2_FRAME_TYPE_SETTINGS,      0x40, false},
    {HTTP2_FRAME_TYPE_SETTINGS,      0x80, false},
    {HTTP2_FRAME_TYPE_PUSH_PROMISE,  0x00, true },
    {HTTP2_FRAME_TYPE_PUSH_PROMISE,  0x01, false},
    {HTTP2_FRAME_TYPE_PUSH_PROMISE,  0x02, false},
    {HTTP2_FRAME_TYPE_PUSH_PROMISE,  0x04, true },
    {HTTP2_FRAME_TYPE_PUSH_PROMISE,  0x08, true },
    {HTTP2_FRAME_TYPE_PUSH_PROMISE,  0x10, false},
    {HTTP2_FRAME_TYPE_PUSH_PROMISE,  0x20, false},
    {HTTP2_FRAME_TYPE_PUSH_PROMISE,  0x40, false},
    {HTTP2_FRAME_TYPE_PUSH_PROMISE,  0x80, false},
    {HTTP2_FRAME_TYPE_PING,          0x00, true },
    {HTTP2_FRAME_TYPE_PING,          0x01, true },
    {HTTP2_FRAME_TYPE_PING,          0x02, false},
    {HTTP2_FRAME_TYPE_PING,          0x04, false},
    {HTTP2_FRAME_TYPE_PING,          0x08, false},
    {HTTP2_FRAME_TYPE_PING,          0x10, false},
    {HTTP2_FRAME_TYPE_PING,          0x20, false},
    {HTTP2_FRAME_TYPE_PING,          0x40, false},
    {HTTP2_FRAME_TYPE_PING,          0x80, false},
    {HTTP2_FRAME_TYPE_GOAWAY,        0x00, true },
    {HTTP2_FRAME_TYPE_GOAWAY,        0x01, false},
    {HTTP2_FRAME_TYPE_GOAWAY,        0x02, false},
    {HTTP2_FRAME_TYPE_GOAWAY,        0x04, false},
    {HTTP2_FRAME_TYPE_GOAWAY,        0x08, false},
    {HTTP2_FRAME_TYPE_GOAWAY,        0x10, false},
    {HTTP2_FRAME_TYPE_GOAWAY,        0x20, false},
    {HTTP2_FRAME_TYPE_GOAWAY,        0x40, false},
    {HTTP2_FRAME_TYPE_GOAWAY,        0x80, false},
    {HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0x00, true },
    {HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0x01, false},
    {HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0x02, false},
    {HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0x04, false},
    {HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0x08, false},
    {HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0x10, false},
    {HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0x20, false},
    {HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0x40, false},
    {HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0x80, false},
    {HTTP2_FRAME_TYPE_CONTINUATION,  0x00, true },
    {HTTP2_FRAME_TYPE_CONTINUATION,  0x01, false},
    {HTTP2_FRAME_TYPE_CONTINUATION,  0x02, false},
    {HTTP2_FRAME_TYPE_CONTINUATION,  0x04, true },
    {HTTP2_FRAME_TYPE_CONTINUATION,  0x08, false},
    {HTTP2_FRAME_TYPE_CONTINUATION,  0x10, false},
    {HTTP2_FRAME_TYPE_CONTINUATION,  0x20, false},
    {HTTP2_FRAME_TYPE_CONTINUATION,  0x40, false},
    {HTTP2_FRAME_TYPE_CONTINUATION,  0x80, false},
    {HTTP2_FRAME_TYPE_MAX,           0x00, true },
    {HTTP2_FRAME_TYPE_MAX,           0x01, true },
    {HTTP2_FRAME_TYPE_MAX,           0x02, true },
    {HTTP2_FRAME_TYPE_MAX,           0x04, true },
    {HTTP2_FRAME_TYPE_MAX,           0x08, true },
    {HTTP2_FRAME_TYPE_MAX,           0x10, true },
    {HTTP2_FRAME_TYPE_MAX,           0x20, true },
    {HTTP2_FRAME_TYPE_MAX,           0x40, true },
    {HTTP2_FRAME_TYPE_MAX,           0x80, true },
  };

  static const uint8_t HTTP2_FRAME_FLAGS_MASKS[HTTP2_FRAME_TYPE_MAX] = {
    HTTP2_FLAGS_DATA_MASK,          HTTP2_FLAGS_HEADERS_MASK,      HTTP2_FLAGS_PRIORITY_MASK, HTTP2_FLAGS_RST_STREAM_MASK,
    HTTP2_FLAGS_SETTINGS_MASK,      HTTP2_FLAGS_PUSH_PROMISE_MASK, HTTP2_FLAGS_PING_MASK,     HTTP2_FLAGS_GOAWAY_MASK,
    HTTP2_FLAGS_WINDOW_UPDATE_MASK, HTTP2_FLAGS_CONTINUATION_MASK,
  };

  for (auto i : http2_frame_flags_test_case) {
    if (i.ftype < HTTP2_FRAME_TYPE_MAX) {
      CHECK(((i.fflags & ~HTTP2_FRAME_FLAGS_MASKS[i.ftype]) == 0) == i.valid);
    }
  }
}
