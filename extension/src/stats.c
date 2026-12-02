#include "modules/stats.h"

#include "access/htup_details.h"
#include "fmgr.h"
#include "funcapi.h"

#include "client_info.h"
#include "shared.h"

PG_FUNCTION_INFO_V1(sql_get_stats);

void stats_init(StatsShared* s) {
  pg_atomic_init_u64(&s->statements, 0);
  pg_atomic_init_u64(&s->commits, 0);
  pg_atomic_init_u64(&s->aborts, 0);
  pg_atomic_init_u64(&s->rollbacks, 0);
}

static bool should_record_stats(void) {
  return (is_replay_client() || CaptureLive) && !ClientIsPsql;
}

uint64_t stats_statements(void) {
  return pg_atomic_read_u64(&Shmem->stats.statements);
}

void stats_add_statement(void) {
  if (should_record_stats()) {
    pg_atomic_fetch_add_u64(&Shmem->stats.statements, 1);
  }
}

void stats_add_statements(uint64_t count) {
  pg_atomic_fetch_add_u64(&Shmem->stats.statements, count);
}

uint64_t stats_commits(void) {
  return pg_atomic_read_u64(&Shmem->stats.commits);
}

void stats_add_commit(void) {
  if (should_record_stats()) {
    pg_atomic_fetch_add_u64(&Shmem->stats.commits, 1);
  }
}

uint64_t stats_rollbacks(void) {
  return pg_atomic_read_u64(&Shmem->stats.rollbacks);
}

void stats_add_rollback(void) {
  if (should_record_stats()) {
    pg_atomic_fetch_add_u64(&Shmem->stats.rollbacks, 1);
  }
}

uint64_t stats_aborts(void) {
  return pg_atomic_read_u64(&Shmem->stats.aborts);
}

void stats_add_abort(void) {
  if (should_record_stats()) {
    pg_atomic_fetch_add_u64(&Shmem->stats.aborts, 1);
  }
}

void reset_stats(void) {
  pg_atomic_write_u64(&Shmem->stats.statements, 0);
  pg_atomic_write_u64(&Shmem->stats.commits, 0);
  pg_atomic_write_u64(&Shmem->stats.aborts, 0);
  pg_atomic_write_u64(&Shmem->stats.rollbacks, 0);
}

Datum sql_get_stats(PG_FUNCTION_ARGS) {
  TupleDesc tupdesc = (TupleDesc)fcinfo->flinfo->fn_extra;
  if (tupdesc == NULL) {
    MemoryContext oldcontext = MemoryContextSwitchTo(fcinfo->flinfo->fn_mcxt);

    if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE) {
      ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
                      errmsg("function returning record called in context "
                             "that cannot accept type record")));
    }
    fcinfo->flinfo->fn_extra = (void*)tupdesc;

    MemoryContextSwitchTo(oldcontext);
  }
  bool nulls[4] = {false, false, false, false};
  Datum values[4];
  values[0] = Int64GetDatum(stats_statements());
  values[1] = Int64GetDatum(stats_commits());
  values[2] = Int64GetDatum(stats_rollbacks());
  values[3] = Int64GetDatum(stats_aborts() - stats_rollbacks());
  if (!PG_ARGISNULL(0) && PG_GETARG_BOOL(0)) {
    reset_stats();
  }

  PG_RETURN_DATUM(HeapTupleGetDatum(heap_form_tuple(tupdesc, values, nulls)));
}
