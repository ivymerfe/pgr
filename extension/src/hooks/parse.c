#include "hooks.h"

#include "tcop/tcopprot.h"

#include "client_info.h"
#include "modules/capture.h"
#include "modules/stats.h"
#include "modules/timing.h"

static parse_command_hook_type prev = NULL;

static void pgr_parse_command_hook(const char* query_string,
                                   const char* stmt_name,
                                   Oid* paramTypes,
                                   int numParams) {
  stats_add_statement();
  send_timing_event(MsgTypeParse);
  StatementIndex++;
  if (capture_gate()) {
    capture_parse(stmt_name, query_string, paramTypes, numParams);
  }
  if (prev) {
    prev(query_string, stmt_name, paramTypes, numParams);
  }
}

void hook_parse_install(void) {
  prev = parse_command_hook;
  parse_command_hook = pgr_parse_command_hook;
}
