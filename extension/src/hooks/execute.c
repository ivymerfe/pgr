#include "hooks.h"

#include "tcop/tcopprot.h"

#include "client_info.h"
#include "modules/capture.h"
#include "modules/stats.h"
#include "modules/timing.h"

static execute_command_hook_type prev = NULL;

static void pgr_execute_command_hook(const char* portal_name, long max_rows) {
  stats_add_statement();
  send_timing_event(MsgTypeExecute);
  StatementIndex++;
  if (capture_gate()) {
    capture_execute(portal_name, max_rows);
  }
  if (prev) {
    prev(portal_name, max_rows);
  }
}

void hook_execute_install(void) {
  prev = execute_command_hook;
  execute_command_hook = pgr_execute_command_hook;
}
