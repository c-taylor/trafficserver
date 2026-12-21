/** @file

    Unit tests for Http2FlushPolicy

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

#include "proxy/http2/HTTP2.h"
#include "proxy/http2/Http2FlushPolicy.h"

namespace
{
using D = Http2FlushDecision;
using E = Http2FlushEvent;
using I = Http2WriteIntent;

constexpr uint32_t THRESHOLD = 131072;
constexpr uint32_t HOLD_MS   = 40; // Any write_time_threshold above 0.
// A full DATA frame: the default SETTINGS_MAX_FRAME_SIZE payload and its header.
constexpr uint32_t FRAME = HTTP2_MAX_FRAME_SIZE + HTTP2_FRAME_HEADER_LEN;

const D NONE{};
const D HAND_OFF{true, I::MORE, false};
const D WRITE_PUSH{true, I::PUSH, false};
const D PUSH_ONLY{false, I::PUSH, false};
const D ARM{false, I::UNCHANGED, true};

Http2FlushInput
input(uint32_t pending, bool may_hold = true)
{
  Http2FlushInput in;
  in.pending   = pending;
  in.threshold = THRESHOLD;
  in.may_hold  = may_hold;
  return in;
}

// A fake session and net VC for http2_flush(): records each action, and the intents reaching the VC, which
// Http2CommonSession passes on only on change.
struct Session {
  uint32_t                 pending         = 0;
  bool                     intent_more     = false;
  bool                     timer_armed     = false;
  uint32_t                 hold_ms         = HOLD_MS; // A dry stream's write_time_threshold.
  uint32_t                 armed_ms        = 0;
  bool                     queued          = false; // Write buffer holds bytes not yet written.
  bool                     priority_queued = false; // A priority pass is queued.
  int                      empty_checks    = 0;
  std::vector<bool>        vc_intents;
  std::vector<E>           intent_events;
  std::vector<std::string> calls;

  uint32_t
  flush_pending() const
  {
    return pending;
  }
  uint32_t
  flush_threshold() const
  {
    return THRESHOLD;
  }
  bool
  flush_intent_more() const
  {
    return intent_more;
  }
  bool
  flush_priority_queued() const
  {
    return priority_queued;
  }
  bool
  flush_buffer_empty()
  {
    ++empty_checks;
    return !queued;
  }
  void
  cancel_flush_timer()
  {
    timer_armed = false;
    calls.push_back("cancel");
  }
  void
  handed_off()
  {
    pending = 0;
    calls.push_back("handed_off");
  }
  void
  set_intent_more(bool more, E event)
  {
    calls.push_back(more ? "more" : "push");
    if (more != intent_more) {
      intent_more = more;
      vc_intents.push_back(more);
      intent_events.push_back(event);
    }
  }
  void
  write_reenable()
  {
    queued = true;
    calls.push_back("reenable");
  }
  void
  arm_flush_timer(uint32_t ms)
  {
    timer_armed = true;
    armed_ms    = ms;
    calls.push_back("arm");
  }

  void
  write_frame(uint32_t len, bool flush_requested, bool more_ready)
  {
    pending += len;
    http2_flush(*this, E::FRAME_WRITTEN, flush_requested, more_ready);
  }

  void
  event(E e)
  {
    http2_flush(*this, e, false, false, hold_ms);
  }

  void
  drain()
  {
    queued = false;
  }
};

static_assert(Http2FlushSession<Session>);

// Pending sizes the table distinguishes.
enum Pending : unsigned { ZERO = 1, UNDER = 2, AT = 4, SOME = UNDER | AT, ANY = ZERO | UNDER | AT };

constexpr uint32_t
pending_bytes(Pending p)
{
  return p == ZERO ? 0 : p == UNDER ? THRESHOLD - 1 : THRESHOLD;
}

// A row matches the inputs it names; -1 matches either value.
struct Row {
  E        event;
  unsigned pending;
  int      flush_requested;
  int      more_ready;
  int      intent_more;
  int      may_hold;
  int      buffer_empty;
  int      priority_queued;
  D        expected;

  bool
  matches(E e, Pending p, const Http2FlushInput &in) const
  {
    auto any = [](int want, bool have) { return want < 0 || static_cast<bool>(want) == have; };
    return event == e && (pending & p) != 0 && any(flush_requested, in.flush_requested) && any(more_ready, in.more_ready) &&
           any(intent_more, in.intent_more) && any(may_hold, in.may_hold) && any(buffer_empty, in.buffer_empty) &&
           any(priority_queued, in.priority_queued);
  }
};

constexpr int X = -1;

// clang-format off
const std::vector<Row> DECISIONS = {
  // event             pending      flush  more   intent hold   empty  queued expected
  {E::FRAME_WRITTEN,   ZERO,        X,     X,     X,     X,     X,     X,     NONE},
  {E::FRAME_WRITTEN,   SOME,        1,     X,     X,     X,     X,     X,     WRITE_PUSH},
  {E::FRAME_WRITTEN,   UNDER,       0,     X,     X,     X,     X,     X,     NONE},
  {E::FRAME_WRITTEN,   AT,          0,     1,     X,     X,     X,     X,     HAND_OFF},
  {E::FRAME_WRITTEN,   AT,          0,     0,     X,     X,     X,     X,     WRITE_PUSH},
  {E::HIGH_WATER,      ZERO,        X,     X,     X,     X,     X,     X,     NONE},
  {E::HIGH_WATER,      SOME,        X,     X,     X,     X,     X,     X,     HAND_OFF},
  {E::NO_WINDOW,       ZERO,        X,     X,     X,     X,     X,     X,     PUSH_ONLY},
  {E::NO_WINDOW,       SOME,        X,     X,     X,     X,     X,     X,     WRITE_PUSH},
  {E::STREAM_DRY,      ZERO,        X,     X,     X,     X,     X,     X,     PUSH_ONLY},
  {E::STREAM_DRY,      SOME,        X,     X,     X,     1,     X,     X,     ARM},
  {E::STREAM_DRY,      SOME,        X,     X,     X,     0,     X,     X,     WRITE_PUSH},
  {E::PRIORITY_DRY,    ZERO,        X,     X,     X,     X,     X,     X,     PUSH_ONLY},
  {E::PRIORITY_DRY,    SOME,        X,     X,     X,     X,     X,     X,     WRITE_PUSH},
  {E::FLUSH_TIMER,     ZERO,        X,     X,     X,     X,     X,     X,     PUSH_ONLY},
  {E::FLUSH_TIMER,     SOME,        X,     X,     X,     X,     X,     X,     WRITE_PUSH},
  {E::CLOSING,         ZERO,        X,     X,     X,     X,     X,     X,     PUSH_ONLY},
  {E::CLOSING,         SOME,        X,     X,     X,     X,     X,     X,     WRITE_PUSH},
  {E::WRITE_TIME,      ZERO,        X,     X,     X,     X,     X,     X,     NONE},
  {E::WRITE_TIME,      SOME,        X,     X,     X,     X,     X,     X,     WRITE_PUSH},
  {E::WRITE_DRAINED,   ZERO,        X,     X,     1,     X,     1,     0,     PUSH_ONLY},
  {E::WRITE_DRAINED,   ZERO,        X,     X,     1,     X,     1,     1,     NONE},
  {E::WRITE_DRAINED,   ZERO,        X,     X,     1,     X,     0,     X,     NONE},
  {E::WRITE_DRAINED,   ANY,         X,     X,     0,     X,     X,     X,     NONE},
  {E::WRITE_DRAINED,   SOME,        X,     X,     1,     X,     X,     X,     NONE},
  {E::PRIORITY_IDLE,   ZERO,        X,     X,     1,     X,     1,     X,     PUSH_ONLY},
  {E::PRIORITY_IDLE,   ZERO,        X,     X,     1,     X,     0,     X,     NONE},
  {E::PRIORITY_IDLE,   ZERO,        X,     X,     0,     X,     X,     X,     NONE},
  {E::PRIORITY_IDLE,   SOME,        X,     X,     X,     1,     X,     X,     ARM},
  {E::PRIORITY_IDLE,   SOME,        X,     X,     X,     0,     X,     X,     WRITE_PUSH},
};
// clang-format on
} // namespace

TEST_CASE("Http2 flush: every event has a name", "[http2][Http2FlushPolicy]")
{
  for (int e = 0; e < HTTP2_FLUSH_EVENTS; ++e) {
    CHECK(std::string_view{http2_flush_event_name(static_cast<E>(e))} != "UNKNOWN");
  }
  CHECK(std::string_view{http2_flush_event_name(static_cast<E>(HTTP2_FLUSH_EVENTS))} == "UNKNOWN");
}

TEST_CASE("Http2 flush: decision table", "[http2][Http2FlushPolicy]")
{
  for (int e = 0; e < HTTP2_FLUSH_EVENTS; ++e) {
    const E event = static_cast<E>(e);
    for (Pending p : {ZERO, UNDER, AT}) {
      for (int bits = 0; bits < 64; ++bits) {
        Http2FlushInput in = input(pending_bytes(p), bits & 1);
        in.intent_more     = bits & 2;
        in.buffer_empty    = bits & 4;
        in.flush_requested = bits & 8;
        in.more_ready      = bits & 16;
        in.priority_queued = bits & 32;
        int matches        = 0;
        D   expected;
        for (const Row &row : DECISIONS) {
          if (row.matches(event, p, in)) {
            ++matches;
            expected = row.expected;
          }
        }
        INFO("event=" << http2_flush_event_name(event) << " pending=" << in.pending << " bits=" << bits);
        // A new event, or a changed decision, needs its rows.
        REQUIRE(matches == 1);
        CHECK(http2_classify_flush(event, in) == expected);
      }
    }
  }
}

TEST_CASE("Http2 flush: priority path", "[http2][Http2FlushPolicy]")
{
  Session s;
  s.write_frame(FRAME, false, true);
  s.write_frame(FRAME, false, true);
  CHECK(s.pending == 2 * FRAME);
  // Connection window exhausted under the threshold.
  s.event(E::NO_WINDOW);
  CHECK(s.pending == 0);
  CHECK(s.queued);
  // A stream runs dry: written at once, whatever the hold.
  s.write_frame(9, false, false);
  s.event(E::PRIORITY_DRY);
  CHECK(s.pending == 0);
  CHECK_FALSE(s.timer_armed);
  // No stream to send with frames pending: arm for the hold, or write at a hold of 0.
  s.write_frame(9, false, false);
  s.event(E::PRIORITY_IDLE);
  CHECK(s.timer_armed);
  CHECK(s.armed_ms == HOLD_MS);
  CHECK(s.pending == 9);
  s.hold_ms = 0;
  s.event(E::PRIORITY_IDLE);
  CHECK(s.pending == 0);
}

TEST_CASE("Http2 flush: a priority hand-off keeps its intent until the stream runs dry", "[http2][Http2FlushPolicy]")
{
  Session s;
  s.write_frame(FRAME, false, true);
  s.event(E::HIGH_WATER);
  CHECK(s.vc_intents == std::vector<bool>{true});
  // The node was deactivated at high water; the hand-off is still queued.
  s.event(E::PRIORITY_IDLE);
  CHECK(s.vc_intents == std::vector<bool>{true});
  // WRITE_READY restarted the stream, which only queues a priority pass.
  s.drain();
  s.priority_queued = true;
  s.event(E::WRITE_DRAINED);
  CHECK(s.vc_intents == std::vector<bool>{true});
  s.priority_queued = false;
  s.write_frame(9, false, false);
  s.event(E::PRIORITY_DRY);
  CHECK(s.vc_intents == std::vector<bool>{true, false});
  CHECK(s.intent_events.back() == E::PRIORITY_DRY);
}

TEST_CASE("Http2 flush: an idle priority tree pushes a drained hand-off", "[http2][Http2FlushPolicy]")
{
  Session s;
  s.write_frame(FRAME, false, true);
  s.event(E::HIGH_WATER);
  // The stream was reset after the pass: nothing follows.
  s.drain();
  s.event(E::PRIORITY_IDLE);
  CHECK(s.vc_intents == std::vector<bool>{true, false});
  CHECK(s.intent_events.back() == E::PRIORITY_IDLE);
}

TEST_CASE("Http2 flush: a dry stream after a hand-off pushes", "[http2][Http2FlushPolicy]")
{
  for (E dry : {E::PRIORITY_DRY, E::NO_WINDOW}) {
    Session s;
    s.write_frame(THRESHOLD, false, true);
    s.event(dry);
    CHECK(s.vc_intents == std::vector<bool>{true, false});
    CHECK(s.intent_events == std::vector<E>{E::FRAME_WRITTEN, dry});
  }
}

TEST_CASE("Http2 flush: END_STREAM and control frames push", "[http2][Http2FlushPolicy]")
{
  Session s;
  s.intent_more = true;
  s.write_frame(17, true, false); // PING ACK
  CHECK(s.vc_intents == std::vector<bool>{false});
}

TEST_CASE("Http2 flush: empty flush leaves the intent", "[http2][Http2FlushPolicy]")
{
  Session s;
  s.write_frame(THRESHOLD, false, true);
  s.drain();
  s.event(E::WRITE_TIME);
  s.event(E::HIGH_WATER);
  CHECK(s.vc_intents == std::vector<bool>{true});
}

TEST_CASE("Http2 flush: reset after hand-off", "[http2][Http2FlushPolicy]")
{
  Session s;
  s.write_frame(THRESHOLD, false, true);
  CHECK(s.vc_intents == std::vector<bool>{true});
  // Still queued: the next write pass follows, so no push yet.
  s.event(E::WRITE_DRAINED);
  CHECK(s.vc_intents == std::vector<bool>{true});
  // The stream is reset; the buffer drains and nothing follows.
  s.drain();
  s.event(E::WRITE_DRAINED);
  CHECK(s.vc_intents == std::vector<bool>{true, false});
  CHECK(s.intent_events.back() == E::WRITE_DRAINED);
}

TEST_CASE("Http2 flush: the flush timer owns frames held after a hand-off", "[http2][Http2FlushPolicy]")
{
  Session s;
  s.write_frame(THRESHOLD, false, true);
  s.drain();
  s.write_frame(1000, false, false);
  s.event(E::STREAM_DRY);
  CHECK(s.timer_armed);
  CHECK(s.vc_intents == std::vector<bool>{true});
  // Drained with frames pending: the armed timer pushes them, not WRITE_DRAINED.
  s.event(E::WRITE_DRAINED);
  CHECK(s.vc_intents == std::vector<bool>{true});
  CHECK(s.pending == 1000);
  s.event(E::FLUSH_TIMER);
  CHECK(s.vc_intents == std::vector<bool>{true, false});
  CHECK(s.pending == 0);
  CHECK_FALSE(s.timer_armed);
}

TEST_CASE("Http2 flush: bulk response", "[http2][Http2FlushPolicy]")
{
  Session s;
  for (uint32_t written = 0; written < 8 * THRESHOLD; written += FRAME) {
    s.write_frame(FRAME, false, true);
    s.drain();
  }
  s.write_frame(FRAME, true, false); // END_STREAM
  CHECK(s.vc_intents == std::vector<bool>{true, false});
  CHECK(s.pending == 0);
  CHECK_FALSE(s.timer_armed);
}

TEST_CASE("Http2 flush: http2_flush() acts in order", "[http2][Http2FlushPolicy]")
{
  using V = std::vector<std::string>;
  Session s;

  // Under the threshold: nothing.
  s.write_frame(1000, false, true);
  CHECK(s.calls.empty());
  // Hand-off: the intent reaches the VC before the write is re-enabled.
  s.write_frame(THRESHOLD, false, true);
  CHECK(s.calls == V{"cancel", "handed_off", "more", "reenable"});
  s.calls.clear();

  // A dry stream arms the timer for its hold and writes nothing; expiry pushes.
  s.write_frame(1000, false, false);
  s.event(E::STREAM_DRY);
  CHECK(s.calls == V{"arm"});
  CHECK(s.armed_ms == HOLD_MS);
  CHECK(s.pending == 1000);
  s.event(E::FLUSH_TIMER);
  CHECK(s.calls == V{"arm", "cancel", "handed_off", "push", "reenable"});
  CHECK(s.vc_intents == std::vector<bool>{true, false});
  s.calls.clear();

  // Nothing pending: high water leaves everything alone.
  s.event(E::HIGH_WATER);
  CHECK(s.calls.empty());

  // A drained buffer after a hand-off pushes without a write.
  s.write_frame(THRESHOLD, false, true);
  s.drain();
  s.calls.clear();
  s.event(E::WRITE_DRAINED);
  CHECK(s.calls == V{"push"});
}

TEST_CASE("Http2 flush: only WRITE_DRAINED and an idle priority tree read the write buffer", "[http2][Http2FlushPolicy]")
{
  Session s;
  s.write_frame(1000, false, true);
  for (int e = 0; e < HTTP2_FLUSH_EVENTS; ++e) {
    const E event = static_cast<E>(e);
    if (event != E::FRAME_WRITTEN && event != E::WRITE_DRAINED && event != E::PRIORITY_IDLE) {
      s.event(event);
    }
  }
  CHECK(s.empty_checks == 0);
  s.event(E::WRITE_DRAINED);
  CHECK(s.empty_checks == 1);
  // With frames pending, PRIORITY_IDLE arms or writes without reading the buffer.
  s.write_frame(1000, false, false);
  s.event(E::PRIORITY_IDLE);
  CHECK(s.empty_checks == 1);
  s.event(E::FLUSH_TIMER);
  s.event(E::PRIORITY_IDLE);
  CHECK(s.empty_checks == 2);
}

TEST_CASE("Http2 flush: a dry stream at a hold of 0 pushes at once", "[http2][Http2FlushPolicy]")
{
  using V = std::vector<std::string>;
  Session s;
  s.hold_ms = 0;
  s.write_frame(1000, false, false);
  s.event(E::STREAM_DRY);
  CHECK(s.calls == V{"cancel", "handed_off", "push", "reenable"});
  CHECK(s.pending == 0);
  CHECK_FALSE(s.timer_armed);
}
