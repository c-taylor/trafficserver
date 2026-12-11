/** @file

  Http2FlushPolicy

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

#include <concepts>
#include <cstdint>

/// Why an HTTP/2 session considers handing its pending frames to the network.
enum class Http2FlushEvent {
  FRAME_WRITTEN, ///< xmit() wrote a frame.
  HIGH_WATER,    ///< A stream with DATA ready found the write buffer at high water.
  NO_WINDOW,     ///< A stream, or the connection, has no flow-control window.
  STREAM_DRY,    ///< A stream on the default send path ran out of data.
  PRIORITY_DRY,  ///< A stream on the priority send path ran out of data.
  FLUSH_TIMER,   ///< The flush timer fired.
  WRITE_TIME,    ///< WRITE_READY found Http2CommonSession::_write_time_threshold elapsed since the last flush.
  WRITE_DRAINED, ///< WRITE_READY, after restarting streams.
  PRIORITY_IDLE, ///< A priority pass found no stream to send.
  CLOSING,       ///< The session is closing with frames still unsent; keep it last.
};

/// The number of Http2FlushEvent values.
constexpr int HTTP2_FLUSH_EVENTS = static_cast<int>(Http2FlushEvent::CLOSING) + 1;

/// The event's name for debug lines; "UNKNOWN" past the last event.
constexpr const char *
http2_flush_event_name(Http2FlushEvent event)
{
  switch (event) {
  case Http2FlushEvent::FRAME_WRITTEN:
    return "FRAME_WRITTEN";
  case Http2FlushEvent::HIGH_WATER:
    return "HIGH_WATER";
  case Http2FlushEvent::NO_WINDOW:
    return "NO_WINDOW";
  case Http2FlushEvent::STREAM_DRY:
    return "STREAM_DRY";
  case Http2FlushEvent::PRIORITY_DRY:
    return "PRIORITY_DRY";
  case Http2FlushEvent::FLUSH_TIMER:
    return "FLUSH_TIMER";
  case Http2FlushEvent::WRITE_TIME:
    return "WRITE_TIME";
  case Http2FlushEvent::WRITE_DRAINED:
    return "WRITE_DRAINED";
  case Http2FlushEvent::PRIORITY_IDLE:
    return "PRIORITY_IDLE";
  case Http2FlushEvent::CLOSING:
    return "CLOSING";
  }
  return "UNKNOWN";
}

/// Write intent for the net VC (NetVConnection::set_write_more()).
enum class Http2WriteIntent {
  UNCHANGED,
  MORE, ///< Hand-off with more to come.
  PUSH, ///< Send everything, including bytes held back.
};

/// Session state the decision depends on.
struct Http2FlushInput {
  uint32_t pending         = 0;     ///< Frame bytes written but not handed off.
  uint32_t threshold       = 0;     ///< Write size threshold in bytes.
  bool     flush_requested = false; ///< FRAME_WRITTEN: the frame must go now (END_STREAM, control frame, tunnel).
  bool     more_ready      = false; ///< FRAME_WRITTEN: the stream has more DATA ready after the frame.
  bool     may_hold        = false; ///< STREAM_DRY, PRIORITY_IDLE: the frames may be held, write_time_threshold being > 0.
  bool     intent_more     = false; ///< The intent last given to the net VC is MORE.
  bool     buffer_empty    = false; ///< WRITE_DRAINED, PRIORITY_IDLE with nothing pending: the write buffer holds nothing.
  bool     priority_queued = false; ///< A priority pass is queued: it writes, or ends in PRIORITY_IDLE.
};

/// What the session does.
struct Http2FlushDecision {
  bool             write     = false; ///< Hand the pending frames to the network.
  Http2WriteIntent intent    = Http2WriteIntent::UNCHANGED;
  bool             arm_timer = false; ///< Arm the flush timer.

  bool operator==(const Http2FlushDecision &) const = default;
};

namespace http2_flush_detail
{
// Hand off pending frames with @a more as the intent; with nothing pending the intent is unchanged.
constexpr Http2FlushDecision
hand_off_or_push(const Http2FlushInput &in, bool more)
{
  if (in.pending == 0) {
    return {};
  }
  return {true, more ? Http2WriteIntent::MORE : Http2WriteIntent::PUSH, false};
}

// Hand off pending frames and push, even with nothing pending.
constexpr Http2FlushDecision
push_always(const Http2FlushInput &in)
{
  return {in.pending > 0, Http2WriteIntent::PUSH, false};
}

// Nothing pending: push a hand-off's held tail once the buffer has drained, since no frame follows to push it.
constexpr Http2FlushDecision
push_if_drained(const Http2FlushInput &in)
{
  if (in.intent_more && in.pending == 0 && in.buffer_empty) {
    return {false, Http2WriteIntent::PUSH, false};
  }
  return {};
}
} // namespace http2_flush_detail

/// Decide whether to hand off, push or arm the flush timer. Pure, so the send paths' write intent can be tested alone.
constexpr Http2FlushDecision
http2_classify_flush(Http2FlushEvent event, const Http2FlushInput &in)
{
  using namespace http2_flush_detail;
  switch (event) {
  case Http2FlushEvent::FRAME_WRITTEN:
    if (in.flush_requested) {
      return hand_off_or_push(in, false);
    }
    if (in.pending >= in.threshold) {
      return hand_off_or_push(in, in.more_ready);
    }
    return {};
  case Http2FlushEvent::HIGH_WATER:
    return hand_off_or_push(in, true);
  case Http2FlushEvent::NO_WINDOW:
  case Http2FlushEvent::PRIORITY_DRY:
  case Http2FlushEvent::FLUSH_TIMER:
  case Http2FlushEvent::CLOSING:
    return push_always(in);
  case Http2FlushEvent::STREAM_DRY:
    if (in.pending > 0 && in.may_hold) {
      return {false, Http2WriteIntent::UNCHANGED, true};
    }
    return push_always(in);
  case Http2FlushEvent::PRIORITY_IDLE:
    if (in.pending > 0) {
      return in.may_hold ? Http2FlushDecision{false, Http2WriteIntent::UNCHANGED, true} : push_always(in);
    }
    // Nothing pending: a stream deactivated at high water still has its hand-off queued, so leave the intent until it drains.
    return push_if_drained(in);
  case Http2FlushEvent::WRITE_TIME:
    return hand_off_or_push(in, false);
  case Http2FlushEvent::WRITE_DRAINED:
    // The queued priority pass decides.
    if (in.priority_queued) {
      return {};
    }
    return push_if_drained(in);
  }
  return {};
}

/// The session operations http2_flush() uses: Http2CommonSession's adapter and the unit tests' fake both satisfy it.
template <typename S>
concept Http2FlushSession = requires(S &s, const S &cs, bool more, Http2FlushEvent event, uint32_t hold_ms) {
  { cs.flush_pending() } -> std::same_as<uint32_t>;
  { cs.flush_threshold() } -> std::same_as<uint32_t>;
  { cs.flush_intent_more() } -> std::same_as<bool>;
  { cs.flush_priority_queued() } -> std::same_as<bool>;
  { s.flush_buffer_empty() } -> std::same_as<bool>;
  { s.cancel_flush_timer() } -> std::same_as<void>;
  { s.handed_off() } -> std::same_as<void>;
  { s.set_intent_more(more, event) } -> std::same_as<void>;
  { s.write_reenable() } -> std::same_as<void>;
  { s.arm_flush_timer(hold_ms) } -> std::same_as<void>;
};

/// Classify @a event against @a session and act on the decision: cancel the flush timer and clear pending before setting the
/// intent, set the intent before writing, arm the timer last. @a hold_ms: the longest a dry stream may hold the frames.
template <Http2FlushSession Session>
void
http2_flush(Session &session, Http2FlushEvent event, bool flush_requested, bool more_ready, uint32_t hold_ms = 0)
{
  Http2FlushInput in;
  in.pending         = session.flush_pending();
  in.threshold       = session.flush_threshold();
  in.flush_requested = flush_requested;
  in.more_ready      = more_ready;
  in.may_hold        = hold_ms > 0;
  in.intent_more     = session.flush_intent_more();
  in.priority_queued = session.flush_priority_queued();
  in.buffer_empty    = (event == Http2FlushEvent::WRITE_DRAINED || (event == Http2FlushEvent::PRIORITY_IDLE && in.pending == 0)) &&
                    session.flush_buffer_empty();

  const Http2FlushDecision decision = http2_classify_flush(event, in);
  if (decision.write) {
    // Nothing is left for the flush timer.
    session.cancel_flush_timer();
    session.handed_off();
  }
  if (decision.intent != Http2WriteIntent::UNCHANGED) {
    session.set_intent_more(decision.intent == Http2WriteIntent::MORE, event);
  }
  if (decision.write) {
    session.write_reenable();
  }
  if (decision.arm_timer) {
    // Hold the frames up to hold_ms for more data.
    session.arm_flush_timer(hold_ms);
  }
}
