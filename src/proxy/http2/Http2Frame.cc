/** @file

  Http2Frame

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

#include "proxy/http2/Http2Frame.h"
#include "iocore/eventsystem/IOBuffer.h"

//
// Http2Frame
//
IOBufferReader *
Http2Frame::reader() const
{
  return this->_ioreader;
}

const Http2FrameHeader &
Http2Frame::header() const
{
  return this->_hdr;
}

bool
Http2Frame::is_from_early_data() const
{
  return this->_from_early_data;
}

//
// Http2FrameHeaderArena
//
void
Http2FrameHeaderArena::append(MIOBuffer *dst, const void *src, int64_t len)
{
  ink_assert(len > 0 && len <= index_to_buffer_size(this->_size_index));

  if (!this->_block || this->_block->write_avail() < len) {
    this->_block = new_IOBufferBlock();
    this->_block->alloc(this->_size_index);
  }

  // The arena block's start is kept at its end, so the clone covers exactly these bytes.
  ::memcpy(this->_block->end(), src, len);
  this->_block->fill(len);
  IOBufferBlock *b = this->_block->clone();
  this->_block->consume(len);
  dst->append_block(b);
}

void
Http2FrameHeaderArena::clear()
{
  this->_block = nullptr;
}

int64_t
Http2FrameHeaderArena::size_index() const
{
  return this->_size_index;
}

const IOBufferData *
Http2FrameHeaderArena::data() const
{
  return this->_block ? this->_block->data.get() : nullptr;
}

bool
http2_release_drained(MIOBuffer *buffer, IOBufferReader *reader)
{
  // The next write starts a new block; init_readers() repoints the reader.
  return buffer != nullptr && !reader->is_read_avail_more_than(0) && buffer->release_full_writer();
}

int64_t
http2_buffer_allocation(int64_t len)
{
  return index_to_buffer_size(iobuffer_size_to_index(len, MAX_BUFFER_SIZE_INDEX));
}

//
// Http2PayloadData
//
Http2PayloadData::Http2PayloadData(const IOBufferReader *reader, int64_t len)
  : _block(reader->block.get()), _offset(reader->start_offset), _len(len)
{
}

Http2PayloadData::iterator::iterator(const IOBufferBlock *block, int64_t offset, int64_t left)
  : _block(left > 0 ? block : nullptr), _offset(offset), _left(left)
{
  this->_skip_empty();
}

void
Http2PayloadData::iterator::_skip_empty()
{
  // Same walk as MIOBuffer::write(const IOBufferBlock *, ...).
  while (this->_block != nullptr && this->_block->read_avail() <= this->_offset) {
    this->_offset -= this->_block->read_avail();
    this->_block   = this->_block->next.get();
  }
}

Http2PinnedData
Http2PayloadData::iterator::operator*() const
{
  // Only BUFFER_SIZE_NOT_ALLOCATED data has block_size() 0, and is pinned uncharged; other data is charged its size.
  return {this->_block->data.get(), this->_block->data->block_size()};
}

Http2PayloadData::iterator &
Http2PayloadData::iterator::operator++()
{
  this->_left   -= std::min(this->_block->read_avail() - this->_offset, this->_left);
  this->_offset  = 0;
  this->_block   = this->_left > 0 ? this->_block->next.get() : nullptr;
  this->_skip_empty();
  return *this;
}

//
// Http2TxFrame
//
int64_t
Http2TxFrame::write_by_reference(MIOBuffer *iobuffer, Http2FrameHeaderArena &arena) const
{
  return this->write_sized(iobuffer, arena);
}

int64_t
Http2TxFrame::write_sized(MIOBuffer *iobuffer, const Http2FrameHeaderArena &arena) const
{
  // After a cloned block, start an arena-sized block, or one sized to a larger frame, rather than one of the buffer's default size.
  const int64_t frame_len = HTTP2_FRAME_HEADER_LEN + this->_hdr.length;
  if (iobuffer->block_write_avail() < frame_len && frame_len <= BUFFER_SIZE_FOR_INDEX(MAX_BUFFER_SIZE_INDEX)) {
    const int64_t index = frame_len <= index_to_buffer_size(arena.size_index()) ?
                            arena.size_index() :
                            iobuffer_size_to_index(frame_len, MAX_BUFFER_SIZE_INDEX);
    iobuffer->append_block(index);
  }
  return this->write_to(iobuffer);
}

//
// DATA Frame
//
int64_t
Http2DataFrame::write_to(MIOBuffer *iobuffer) const
{
  // Write frame header
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  int64_t len = iobuffer->write(buf, sizeof(buf));

  // Write frame payload
  if (this->_reader && this->_payload_len > 0) {
    int64_t written = 0;
    // Fill current IOBufferBlock as much as possible to reduce SSL_write() calls
    while (written < this->_payload_len) {
      int64_t read_len = std::min(this->_payload_len - written, this->_reader->block_read_avail());

      if (iobuffer->block_write_avail() < read_len) {
        // This block size is the buffer size that we pass to SSLWriteBuffer
        iobuffer->append_block(Http2::write_buffer_block_size_index);
      }

      written += iobuffer->write(this->_reader->start(), read_len);
      this->_reader->consume(read_len);
    }
    len += written;
  }

  return len;
}

// Clones share the source IOBufferData and have no write space (_buf_end == _end).
int64_t
Http2DataFrame::write_by_reference(MIOBuffer *iobuffer, Http2FrameHeaderArena &arena) const
{
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  arena.append(iobuffer, buf, sizeof(buf));
  int64_t len = sizeof(buf);

  if (this->_reader && this->_payload_len > 0) {
    // send_a_data_frame() bounds the payload by read_avail().
    int64_t written = iobuffer->write(this->_reader, this->_payload_len);
    ink_release_assert(written == static_cast<int64_t>(this->_payload_len));
    this->_reader->consume(written);
    len += written;
  }

  return len;
}

Http2PayloadData
Http2DataFrame::payload_data() const
{
  if (this->_reader == nullptr || this->_payload_len == 0) {
    return {};
  }
  return {this->_reader, this->_payload_len};
}

//
// HEADERS Frame
//
int64_t
Http2HeadersFrame::write_to(MIOBuffer *iobuffer) const
{
  // Validation
  if (this->_hdr_block_len > Http2::max_frame_size) {
    return -1;
  }

  // Write frame header
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  int64_t len = iobuffer->write(buf, sizeof(buf));

  // Write frame payload
  if (this->_hdr_block && this->_hdr_block_len > 0) {
    len += iobuffer->write(this->_hdr_block, this->_hdr_block_len);
  }

  return len;
}

//
// PRIORITY Frame
//
int64_t
Http2PriorityFrame::write_to(MIOBuffer * /* iobuffer ATS_UNUSED */) const
{
  ink_abort("not supported yet");

  return 0;
}

//
// RST_STREM Frame
//
int64_t
Http2RstStreamFrame::write_to(MIOBuffer *iobuffer) const
{
  // Write frame header
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  int64_t len = iobuffer->write(buf, sizeof(buf));

  // Write frame payload
  uint8_t payload[HTTP2_RST_STREAM_LEN];
  http2_write_rst_stream(this->_error_code, make_iovec(payload));
  len += iobuffer->write(payload, sizeof(payload));

  return len;
}

//
// SETTINGS Frame
//
int64_t
Http2SettingsFrame::write_to(MIOBuffer *iobuffer) const
{
  // Write frame header
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  int64_t len = iobuffer->write(buf, sizeof(buf));

  // Write frame payload
  for (uint32_t i = 0; i < this->_psize; ++i) {
    Http2SettingsParameter *p = this->_params + i;

    uint8_t p_buf[HTTP2_SETTINGS_PARAMETER_LEN];
    http2_write_settings(*p, make_iovec(p_buf));
    len += iobuffer->write(p_buf, sizeof(p_buf));
  }

  return len;
}

//
// PUSH_PROMISE Frame
//
int64_t
Http2PushPromiseFrame::write_to(MIOBuffer *iobuffer) const
{
  // Validation
  if (this->_hdr_block_len > Http2::max_frame_size) {
    return -1;
  }

  // Write frame header
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  int64_t len = iobuffer->write(buf, sizeof(buf));

  // Write frame payload
  uint8_t p_buf[HTTP2_MAX_FRAME_SIZE];
  http2_write_push_promise(this->_params, this->_hdr_block, this->_hdr_block_len, make_iovec(p_buf));
  len += iobuffer->write(p_buf, sizeof(Http2StreamId) + this->_hdr_block_len);

  return len;
}

//
// PING Frame
//
int64_t
Http2PingFrame::write_to(MIOBuffer *iobuffer) const
{
  // Write frame header
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  int64_t len = iobuffer->write(buf, sizeof(buf));

  // Write frame payload
  uint8_t payload[HTTP2_PING_LEN] = {0};
  http2_write_ping(this->_opaque_data, make_iovec(payload));
  len += iobuffer->write(payload, sizeof(payload));

  return len;
}

//
// GOAWAY Frame
//
int64_t
Http2GoawayFrame::write_to(MIOBuffer *iobuffer) const
{
  // Write frame header
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  int64_t len = iobuffer->write(buf, sizeof(buf));

  // Write frame payload
  uint8_t payload[HTTP2_GOAWAY_LEN];
  http2_write_goaway(this->_params, make_iovec(payload));
  len += iobuffer->write(payload, sizeof(payload));

  return len;
}

//
// WINDOW_UPDATE Frame
//
int64_t
Http2WindowUpdateFrame::write_to(MIOBuffer *iobuffer) const
{
  // Write frame header
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  int64_t len = iobuffer->write(buf, sizeof(buf));

  // Write frame payload
  uint8_t payload[HTTP2_WINDOW_UPDATE_LEN];
  http2_write_window_update(this->_window, make_iovec(payload));
  len += iobuffer->write(payload, sizeof(payload));

  return len;
}

//
// CONTINUATION Frame
//
int64_t
Http2ContinuationFrame::write_to(MIOBuffer *iobuffer) const
{
  // Validation
  if (this->_hdr_block_len > Http2::max_frame_size) {
    return -1;
  }

  // Write frame header
  uint8_t buf[HTTP2_FRAME_HEADER_LEN];
  http2_write_frame_header(this->_hdr, make_iovec(buf));
  int64_t len = iobuffer->write(buf, sizeof(buf));

  // Write frame payload
  if (this->_hdr_block && this->_hdr_block_len > 0) {
    len += iobuffer->write(this->_hdr_block, this->_hdr_block_len);
  }

  return len;
}
