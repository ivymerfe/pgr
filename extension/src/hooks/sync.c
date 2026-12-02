#include "hooks.h"

#include "tcop/tcopprot.h"

#include "modules/capture.h"
#include "modules/stats.h"
#include "modules/timing.h"

static sync_command_hook_type prev = NULL;

static void pgr_sync_command_hook(void) {
  stats_add_statement();
  send_timing_event(MsgTypeSync);
  if (capture_gate()) {
    capture_sync();
  }
  if (prev) {
    prev();
  }
}

void hook_sync_install(void) {
  prev = sync_command_hook;
  sync_command_hook = pgr_sync_command_hook;
}
