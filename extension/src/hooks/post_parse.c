#include "hooks.h"

#include "access/xact.h"
#include "parser/analyze.h"
#include "utils/timestamp.h"

#include "client_info.h"
#include "modules/trace.h"

static post_parse_analyze_hook_type prev = NULL;

static void pgr_post_parse_analyze_hook(ParseState* pstate,
                                        Query* query,
                                        JumbleState* jstate) {
  if (is_replay_client()) {
    long secs;
    int usecs;
    TimestampDifference(GetCurrentStatementStartTimestamp(),
                        GetCurrentTimestamp(), &secs, &usecs);
    send_trace_event('p', (uint32)(secs * 1000000L + usecs));
  }
  if (prev) {
    prev(pstate, query, jstate);
  }
}

void hook_post_parse_install(void) {
  prev = post_parse_analyze_hook;
  post_parse_analyze_hook = pgr_post_parse_analyze_hook;
}
