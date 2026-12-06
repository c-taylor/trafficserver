/** @file

  Debug builds: detect a tail that TCP holds unsent after a write that should have pushed it.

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

#include "iocore/eventsystem/Continuation.h"
#include "iocore/eventsystem/Event.h"

class UnixNetVConnection;

/// Under the net_write_more debug tag, log "unsent tail" for a held tail still there RECHECK_MS after a write that should have
/// pushed it: straight after a send, TSQ, softirq and pacing timing can leave bytes briefly unsent with none in flight. It
/// compiles into every build; only Debug builds call it.
struct UnsentTailCheck : public Continuation {
  static constexpr int RECHECK_MS = 50;

  /// Bytes TCP holds unsent on fd with none in flight, when fewer than one MSS, so that no ACK will send them; 0 otherwise,
  /// and off Linux.
  static int held_tail_bytes(int fd);

  UnsentTailCheck();

  /// Check @a vc's socket after the write named @a at; at most one check is pending.
  void check(UnixNetVConnection *vc, const char *at);
  void cancel();
  int  recheck(int event, Event *e);

  UnixNetVConnection *vc     = nullptr;
  Event              *event  = nullptr;
  const char         *at     = nullptr;
  int                 fd     = -1;
  int                 unsent = 0;
};
