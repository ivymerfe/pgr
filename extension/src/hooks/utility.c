#include "hooks.h"

#include "access/xact.h"
#include "catalog/namespace.h"
#include "catalog/pg_class.h"
#include "tcop/utility.h"
#include "utils/lsyscache.h"

#include "modules/session.h"
#include "modules/stats.h"
#include "modules/trace.h"

static ProcessUtility_hook_type prev = NULL;

static void mark_dirty_copy(Node* parsetree) {
  if (!session_active() || !IsA(parsetree, CopyStmt)) {
    return;
  }
  CopyStmt* cs = (CopyStmt*)parsetree;
  if (!cs->is_from || cs->relation == NULL) {
    return;
  }
  Oid relid = RangeVarGetRelid(cs->relation, NoLock, true);
  if (OidIsValid(relid) && get_rel_persistence(relid) == RELPERSISTENCE_TEMP) {
    session_mark_dirty(relid);
  }
}

static void pgr_ProcessUtility_hook(PlannedStmt* pstmt,
                                    const char* queryString,
                                    bool readOnlyTree,
                                    ProcessUtilityContext context,
                                    ParamListInfo params,
                                    QueryEnvironment* queryEnv,
                                    DestReceiver* dest,
                                    QueryCompletion* qc) {
  IsUserTransaction = true;
  mark_dirty_copy(pstmt->utilityStmt);
  if (IsTransactionBlock()) {
    Node* parsetree = pstmt->utilityStmt;
    if (IsA(parsetree, TransactionStmt)) {
      TransactionStmt* stmt = (TransactionStmt*)parsetree;
      if (stmt->kind == TRANS_STMT_ROLLBACK) {
        stats_add_rollback();
      }
    }
  }
  trace_begin();
  if (prev) {
    prev(pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc);
  } else {
    standard_ProcessUtility(pstmt, queryString, readOnlyTree, context, params,
                            queryEnv, dest, qc);
  }
  trace_end('U');
}

void hook_utility_install(void) {
  prev = ProcessUtility_hook;
  ProcessUtility_hook = pgr_ProcessUtility_hook;
}
