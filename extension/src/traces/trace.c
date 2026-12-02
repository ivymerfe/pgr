#include "modules/trace.h"

#include "fmgr.h"
#include "portability/instr_time.h"

#include "client_info.h"
#include "shared.h"

PG_FUNCTION_INFO_V1(sql_trace_start);
PG_FUNCTION_INFO_V1(sql_trace_stop);

static instr_time TraceStart;

void trace_shared_init(TraceShared* t) {
  pg_atomic_init_u32(&t->id, 0);
  pg_atomic_init_u32(&t->running, 0);
  pg_atomic_init_u32(&t->generation, 0);
  SpinLockInit(&t->lock);
  t->worker_pid = 0;
  t->latch = NULL;
  ring_init(&t->ring);
}

bool trace_running(void) {
  return pg_atomic_read_u32(&Shmem->trace.running) != 0;
}

uint32 trace_generation(void) {
  return pg_atomic_read_u32(&Shmem->trace.generation);
}

uint32 trace_id(void) {
  return pg_atomic_read_u32(&Shmem->trace.id);
}

void trace_wakeup(void) {
  Latch* l = Shmem->trace.latch;
  if (l) {
    SetLatch(l);
  }
}

void send_trace_event(char event_type, uint32 duration_us) {
  if (!Shmem || !trace_running()) {
    return;
  }
  uint32 index = (uint32)StatementIndex;
  char buf[13];
  memcpy(buf, &MyReplayId, 4);
  memcpy(buf + 4, &index, 4);
  memcpy(buf + 8, &duration_us, 4);
  buf[12] = event_type;
  ring_push(&Shmem->trace.ring, buf, sizeof(buf));
  trace_wakeup();
}

void trace_begin(void) {
  if (!is_replay_client() || !trace_running()) {
    return;
  }
  INSTR_TIME_SET_CURRENT(TraceStart);
}

void trace_end(char event_type) {
  if (!is_replay_client() || !trace_running()) {
    return;
  }
  instr_time now;
  INSTR_TIME_SET_CURRENT(now);
  INSTR_TIME_SUBTRACT(now, TraceStart);
  send_trace_event(event_type, (uint32)INSTR_TIME_GET_MICROSEC(now));
}

Datum sql_trace_start(__attribute__((unused)) PG_FUNCTION_ARGS) {
  uint32 id = reserve_id("traces", "ptr");
  TraceShared* t = &Shmem->trace;
  pg_atomic_write_u32(&t->id, id);
  pg_atomic_fetch_add_u32(&t->generation, 1);
  pg_atomic_write_u32(&t->running, 1);
  trace_worker_ensure();
  trace_wakeup();
  PG_RETURN_INT32(id);
}

Datum sql_trace_stop(__attribute__((unused)) PG_FUNCTION_ARGS) {
  if (trace_running()) {
    pg_atomic_write_u32(&Shmem->trace.running, 0);
    trace_wakeup();
  }
  PG_RETURN_BOOL(true);
}
