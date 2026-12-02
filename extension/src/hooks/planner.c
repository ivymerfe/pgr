#include "hooks.h"

#include "optimizer/planner.h"

#include "modules/trace.h"

static planner_hook_type prev = NULL;

static PlannedStmt* pgr_planner_hook(Query* parse,
                                     const char* query_string,
                                     int cursorOptions,
                                     ParamListInfo boundParams) {
  PlannedStmt* result;

  trace_begin();
  if (prev) {
    result = prev(parse, query_string, cursorOptions, boundParams);
  } else {
    result = standard_planner(parse, query_string, cursorOptions, boundParams);
  }
  trace_end('P');
  return result;
}

void hook_planner_install(void) {
  prev = planner_hook;
  planner_hook = pgr_planner_hook;
}
