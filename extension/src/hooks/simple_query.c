#include "hooks.h"

#include "tcop/tcopprot.h"

#include "client_info.h"
#include "modules/capture.h"
#include "modules/stats.h"
#include "modules/timing.h"

static simple_query_hook_type prev = NULL;

static void pgr_simple_query_hook(const char* query_string) {
  stats_add_statement();
  send_timing_event(MsgTypeSimpleQuery);
  StatementIndex++;
  if (capture_gate()) {
    capture_simple_query(query_string);
  }
  if (prev) {
    prev(query_string);
  }
}

void hook_simple_query_install(void) {
  prev = simple_query_hook;
  simple_query_hook = pgr_simple_query_hook;
}
