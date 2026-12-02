#include "hooks.h"

#include "tcop/tcopprot.h"

#include "modules/capture.h"
#include "modules/stats.h"
#include "modules/timing.h"

static close_command_hook_type prev = NULL;

static void pgr_close_command_hook(int close_type, const char* close_target) {
  stats_add_statement();
  send_timing_event(MsgTypeClose);
  if (capture_gate()) {
    capture_close(close_type, close_target);
  }
  if (prev) {
    prev(close_type, close_target);
  }
}

void hook_close_install(void) {
  prev = close_command_hook;
  close_command_hook = pgr_close_command_hook;
}
