#pragma once

#include "common.h"

typedef struct {
  pg_atomic_uint64 statements;
  pg_atomic_uint64 commits;
  pg_atomic_uint64 aborts;
  pg_atomic_uint64 rollbacks;
} StatsShared;

void stats_init(StatsShared* s);
uint64_t stats_statements(void);
void stats_add_statement(void);
void stats_add_statements(uint64_t count);
uint64_t stats_commits(void);
void stats_add_commit(void);
uint64_t stats_rollbacks(void);
void stats_add_rollback(void);
uint64_t stats_aborts(void);
void stats_add_abort(void);
void reset_stats(void);
