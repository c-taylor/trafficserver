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

#pragma once

#include "iocore/eventsystem/IOBuffer.h"

#include "proxy/http2/HTTP2.h"
#include "proxy/http2/Http2PinLedger.h"

/**
   Incoming HTTP/2 Frame
 */
class Http2Frame
{
public:
  Http2Frame(const Http2FrameHeader &h, IOBufferReader *r, bool e = false) : _hdr(h), _ioreader(r), _from_early_data(e) {}

  // Accessor
  IOBufferReader         *reader() const;
  const Http2FrameHeader &header() const;
  bool                    is_from_early_data() const;

private:
  Http2FrameHeader _hdr;
  IOBufferReader  *_ioreader        = nullptr;
  bool             _from_early_data = false;
};

/// Small IOBufferData that frame headers are copied into; the write buffer gets a clone of each header's bytes.
class Http2FrameHeaderArena
{
public:
  explicit Http2FrameHeaderArena(int64_t size_index) : _size_index(size_index) {}

  // Copy @a len bytes into the arena and append a clone of exactly those bytes to @a dst.
  void append(MIOBuffer *dst, const void *src, int64_t len);

  // Drop the arena's reference; clones keep the data alive.
  void clear();

  int64_t size_index() const;

  // The IOBufferData currently being filled, or nullptr. For tests.
  const IOBufferData *data() const;

private:
  Ptr<IOBufferBlock> _block;
  int64_t            _size_index;
};

// Drop a drained buffer's blocks when its last has no write space (a clone or a full block), so none stays pinned; true if dropped.
bool http2_release_drained(MIOBuffer *buffer, IOBufferReader *reader);

// Bytes an IOBufferData for @a len bytes allocates. A cache fragment is read into one sized to its length (CacheVC::handleRead).
int64_t http2_buffer_allocation(int64_t len);

/// The IOBufferData that a reader's next bytes lie in, in order, as Http2PinnedData.
class Http2PayloadData
{
public:
  class iterator
  {
  public:
    iterator() = default;
    iterator(const IOBufferBlock *block, int64_t offset, int64_t left);

    Http2PinnedData operator*() const;
    iterator       &operator++();
    // Enough for begin() != end(): an exhausted iterator has no block.
    bool
    operator!=(const iterator &other) const
    {
      return _block != other._block;
    }

  private:
    void _skip_empty();

    const IOBufferBlock *_block  = nullptr;
    int64_t              _offset = 0;
    int64_t              _left   = 0;
  };

  Http2PayloadData() = default;
  Http2PayloadData(const IOBufferReader *reader, int64_t len);

  iterator
  begin() const
  {
    return {_block, _offset, _len};
  }
  iterator
  end() const
  {
    return {};
  }

private:
  const IOBufferBlock *_block  = nullptr;
  int64_t              _offset = 0;
  int64_t              _len    = 0;
};

/**
   Outgoing HTTP/2 Frame
 */
class Http2TxFrame
{
public:
  Http2TxFrame(const Http2FrameHeader &h) : _hdr(h) {}
  virtual ~Http2TxFrame() {}

  // Don't allocate on heap
  void *operator new(std::size_t)   = delete;
  void *operator new[](std::size_t) = delete;

  // Copy the whole frame into @a iobuffer.
  virtual int64_t write_to(MIOBuffer *iobuffer) const = 0;

  // Write the frame with its payload appended by reference where supported (DATA), the header via @a arena.
  virtual int64_t write_by_reference(MIOBuffer *iobuffer, Http2FrameHeaderArena &arena) const;

  // Copy the whole frame, into a new block sized to it, by @a arena's size index, if the current block lacks the space.
  int64_t write_sized(MIOBuffer *iobuffer, const Http2FrameHeaderArena &arena) const;

  // Source data write_by_reference() would pin; empty for frames it copies.
  virtual Http2PayloadData
  payload_data() const
  {
    return {};
  }

  // Header and payload bytes.
  int64_t
  length() const
  {
    return HTTP2_FRAME_HEADER_LEN + this->_hdr.length;
  }

  // Payload bytes, without the header.
  int64_t
  payload_length() const
  {
    return this->_hdr.length;
  }

protected:
  Http2FrameHeader _hdr;
};

// Whether a session may append @a frame's payload by reference: a payload under @a min_size bytes is copied.
inline bool
http2_payload_by_reference(const Http2TxFrame &frame, int64_t min_size)
{
  return frame.payload_length() >= min_size;
}

/**
   DATA Frame
 */
class Http2DataFrame : public Http2TxFrame
{
public:
  Http2DataFrame(Http2StreamId stream_id, uint8_t flags, IOBufferReader *r, uint32_t l)
    : Http2TxFrame({l, HTTP2_FRAME_TYPE_DATA, flags, stream_id}), _reader(r), _payload_len(l)
  {
  }

  int64_t          write_to(MIOBuffer *iobuffer) const override;
  int64_t          write_by_reference(MIOBuffer *iobuffer, Http2FrameHeaderArena &arena) const override;
  Http2PayloadData payload_data() const override;

private:
  IOBufferReader *_reader      = nullptr;
  uint32_t        _payload_len = 0;
};

/**
   HEADERS Frame

   TODO: support priority info & padding using Http2HeadersParameter
 */
class Http2HeadersFrame : public Http2TxFrame
{
public:
  Http2HeadersFrame(Http2StreamId stream_id, uint8_t flags, uint8_t *h, uint32_t l)
    : Http2TxFrame({l, HTTP2_FRAME_TYPE_HEADERS, flags, stream_id}), _hdr_block(h), _hdr_block_len(l)
  {
  }

  int64_t write_to(MIOBuffer *iobuffer) const override;

private:
  uint8_t *_hdr_block     = nullptr;
  uint32_t _hdr_block_len = 0;
};

/**
   PRIORITY Frame

   TODO: implement xmit function
 */
class Http2PriorityFrame : public Http2TxFrame
{
public:
  Http2PriorityFrame(Http2StreamId stream_id, uint8_t flags, Http2Priority p)
    : Http2TxFrame({HTTP2_PRIORITY_LEN, HTTP2_FRAME_TYPE_PRIORITY, flags, stream_id}), _params(p)
  {
  }

  int64_t write_to(MIOBuffer *iobuffer) const override;

private:
  Http2Priority _params;
};

/**
   RST_STREAM Frame
 */
class Http2RstStreamFrame : public Http2TxFrame
{
public:
  Http2RstStreamFrame(Http2StreamId stream_id, uint32_t e)
    : Http2TxFrame({HTTP2_RST_STREAM_LEN, HTTP2_FRAME_TYPE_RST_STREAM, HTTP2_FRAME_NO_FLAG, stream_id}), _error_code(e)
  {
  }

  int64_t write_to(MIOBuffer *iobuffer) const override;

private:
  uint32_t _error_code;
};

/**
   SETTINGS Frame
 */
class Http2SettingsFrame : public Http2TxFrame
{
public:
  Http2SettingsFrame(Http2StreamId stream_id, uint8_t flags) : Http2TxFrame({0, HTTP2_FRAME_TYPE_SETTINGS, flags, stream_id}) {}
  Http2SettingsFrame(Http2StreamId stream_id, uint8_t flags, Http2SettingsParameter *p, uint32_t s)
    : Http2TxFrame({static_cast<uint32_t>(HTTP2_SETTINGS_PARAMETER_LEN) * s, HTTP2_FRAME_TYPE_SETTINGS, flags, stream_id}),
      _params(p),
      _psize(s)
  {
  }

  int64_t write_to(MIOBuffer *iobuffer) const override;

private:
  Http2SettingsParameter *_params = nullptr;
  uint32_t                _psize  = 0;
};

/**
   PUSH_PROMISE Frame

   TODO: support padding
 */
class Http2PushPromiseFrame : public Http2TxFrame
{
public:
  Http2PushPromiseFrame(Http2StreamId stream_id, uint8_t flags, Http2PushPromise p, uint8_t *h, uint32_t l)
    : Http2TxFrame({l + static_cast<uint32_t>(sizeof(Http2StreamId)), HTTP2_FRAME_TYPE_PUSH_PROMISE, flags, stream_id}),
      _params(p),
      _hdr_block(h),
      _hdr_block_len(l)
  {
  }

  int64_t write_to(MIOBuffer *iobuffer) const override;

private:
  Http2PushPromise _params;
  uint8_t         *_hdr_block     = nullptr;
  uint32_t         _hdr_block_len = 0;
};

/**
   PING Frame
 */
class Http2PingFrame : public Http2TxFrame
{
public:
  Http2PingFrame(Http2StreamId stream_id, uint8_t flags, const uint8_t *data)
    : Http2TxFrame({HTTP2_PING_LEN, HTTP2_FRAME_TYPE_PING, flags, stream_id}), _opaque_data(data)
  {
  }

  int64_t write_to(MIOBuffer *iobuffer) const override;

private:
  const uint8_t *_opaque_data;
};

/**
   GOAWAY Frame

   TODO: support Additional Debug Data
 */
class Http2GoawayFrame : public Http2TxFrame
{
public:
  Http2GoawayFrame(Http2Goaway p)
    : Http2TxFrame({HTTP2_GOAWAY_LEN, HTTP2_FRAME_TYPE_GOAWAY, HTTP2_FRAME_NO_FLAG, HTTP2_CONNECTION_CONTROL_STREAM}), _params(p)
  {
  }

  int64_t write_to(MIOBuffer *iobuffer) const override;

private:
  Http2Goaway _params;
};

/**
   WINDOW_UPDATE Frame
 */
class Http2WindowUpdateFrame : public Http2TxFrame
{
public:
  Http2WindowUpdateFrame(Http2StreamId stream_id, uint32_t w)
    : Http2TxFrame({HTTP2_WINDOW_UPDATE_LEN, HTTP2_FRAME_TYPE_WINDOW_UPDATE, HTTP2_FRAME_NO_FLAG, stream_id}), _window(w)
  {
  }

  int64_t write_to(MIOBuffer *iobuffer) const override;

private:
  uint32_t _window = 0;
};

/**
   CONTINUATION Frame
 */
class Http2ContinuationFrame : public Http2TxFrame
{
public:
  Http2ContinuationFrame(Http2StreamId stream_id, uint8_t flags, uint8_t *h, uint32_t l)
    : Http2TxFrame({l, HTTP2_FRAME_TYPE_CONTINUATION, flags, stream_id}), _hdr_block(h), _hdr_block_len(l)
  {
  }

  int64_t write_to(MIOBuffer *iobuffer) const override;

private:
  uint8_t *_hdr_block     = nullptr;
  uint32_t _hdr_block_len = 0;
};
