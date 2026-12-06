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

#include "UnsentTailCheck.h"
#include "P_UnixNetVConnection.h"
#include "iocore/eventsystem/EThread.h"
#include "tscore/ink_platform.h"

#include <sys/ioctl.h>

#if defined(__linux__)
#include <linux/sockios.h>
#endif

namespace
{
DbgCtl dbg_ctl_net_write_more{"net_write_more"};
} // namespace

int
UnsentTailCheck::held_tail_bytes(int fd)
{
#if defined(__linux__)
  int       queued = 0;
  int       unsent = 0;
  tcp_info  info{};
  socklen_t len = sizeof(info);
  if (ioctl(fd, TIOCOUTQ, &queued) != 0 || ioctl(fd, SIOCOUTQNSD, &unsent) != 0 || unsent <= 0 || queued != unsent ||
      getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) != 0 || unsent >= static_cast<int>(info.tcpi_snd_mss)) {
    return 0;
  }
  return unsent;
#else
  (void)fd;
  return 0;
#endif
}

UnsentTailCheck::UnsentTailCheck() : Continuation(nullptr)
{
  SET_HANDLER(&UnsentTailCheck::recheck);
}

void
UnsentTailCheck::check(UnixNetVConnection *a_vc, const char *a_at)
{
  if (!dbg_ctl_net_write_more.on() || this->event != nullptr) {
    return;
  }
  const int a_fd     = a_vc->con.sock.get_fd();
  const int a_unsent = held_tail_bytes(a_fd);
  if (a_unsent == 0) {
    return;
  }
  this->vc     = a_vc;
  this->at     = a_at;
  this->fd     = a_fd;
  this->unsent = a_unsent;
  this->event  = this_ethread()->schedule_in(this, HRTIME_MSECONDS(RECHECK_MS));
}

void
UnsentTailCheck::cancel()
{
  if (this->event != nullptr) {
    this->event->cancel();
    this->event = nullptr;
  }
}

int
UnsentTailCheck::recheck(int /* event ATS_UNUSED */, Event * /* e ATS_UNUSED */)
{
  this->event = nullptr;
  // clear() cancels the check, so the VC is still this one; its socket may have closed.
  if (this->vc->closed || this->vc->con.sock.get_fd() != this->fd) {
    return EVENT_DONE;
  }
  if (const int now = held_tail_bytes(this->fd); now > 0 && now == this->unsent) {
    DbgPrint(dbg_ctl_net_write_more, "unsent tail fd=%d at=%s unsent=%d", this->fd, this->at, now);
  }
  return EVENT_DONE;
}
