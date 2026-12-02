#include "hooks.h"

#include "catalog/pg_class.h"
#include "executor/executor.h"
#include "parser/parsetree.h"
#include "utils/lsyscache.h"

#include "modules/session.h"
#include "modules/trace.h"

static ExecutorStart_hook_type prev_start = NULL;
static ExecutorRun_hook_type prev_run = NULL;

static void mark_dirty_targets(PlannedStmt* pstmt) {
  if (!session_active()) {
    return;
  }
  ListCell* lc;
  foreach (lc, pstmt->resultRelations) {
    Index rti = lfirst_int(lc);
    RangeTblEntry* rte = rt_fetch(rti, pstmt->rtable);
    if (rte->rtekind == RTE_RELATION &&
        get_rel_persistence(rte->relid) == RELPERSISTENCE_TEMP) {
      session_mark_dirty(rte->relid);
    }
  }
}

static void pgr_ExecutorStart_hook(QueryDesc* queryDesc, int eflags) {
  IsUserTransaction = true;
  if (!(eflags & EXEC_FLAG_EXPLAIN_ONLY)) {
    mark_dirty_targets(queryDesc->plannedstmt);
  }
  trace_begin();
  if (prev_start) {
    prev_start(queryDesc, eflags);
  } else {
    standard_ExecutorStart(queryDesc, eflags);
  }
  trace_end('S');
}

static void pgr_ExecutorRun_hook(QueryDesc* queryDesc,
                                 ScanDirection direction,
                                 uint64 count) {
  trace_begin();
  if (prev_run) {
    prev_run(queryDesc, direction, count);
  } else {
    standard_ExecutorRun(queryDesc, direction, count);
  }
  trace_end('E');
}

void hook_executor_install(void) {
  prev_start = ExecutorStart_hook;
  ExecutorStart_hook = pgr_ExecutorStart_hook;
  prev_run = ExecutorRun_hook;
  ExecutorRun_hook = pgr_ExecutorRun_hook;
}
