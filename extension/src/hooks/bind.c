#include "hooks.h"

#include "tcop/tcopprot.h"

#include "client_info.h"
#include "modules/capture.h"
#include "modules/stats.h"
#include "modules/timing.h"

static bind_command_hook_type prev = NULL;

static void pgr_bind_command_hook(const char* portal_name,
                                  const char* stmt_name,
                                  int numPFormats,
                                  int16* pformats,
                                  int numRFormats,
                                  int16* rformats,
                                  int numParams,
                                  ParamListInfo params) {
  stats_add_statement();
  send_timing_event(MsgTypeBind);
  StatementIndex++;
  if (capture_gate()) {
    capture_bind(portal_name, stmt_name, numRFormats, rformats, numParams,
                 params);
  }
  if (prev) {
    prev(portal_name, stmt_name, numPFormats, pformats, numRFormats, rformats,
         numParams, params);
  }
}

void hook_bind_install(void) {
  prev = bind_command_hook;
  bind_command_hook = pgr_bind_command_hook;
}
