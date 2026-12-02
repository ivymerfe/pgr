#include "modules/timing.h"

#include "fmgr.h"
#include "utils/timestamp.h"

#include "client_info.h"
#include "shared.h"

PG_FUNCTION_INFO_V1(sql_timings_start);
PG_FUNCTION_INFO_V1(sql_timings_stop);

void timing_shared_init(TimingShared* t) {
  pg_atomic_init_u32(&t->id, 0);
  pg_atomic_init_u32(&t->running, 0);
  pg_atomic_init_u32(&t->generation, 0);
  SpinLockInit(&t->lock);
  t->worker_pid = 0;
  t->latch = NULL;
  ring_init(&t->ring);
}

bool timing_running(void) {
  return pg_atomic_read_u32(&Shmem->timing.running) != 0;
}

uint32 timing_generation(void) {
  return pg_atomic_read_u32(&Shmem->timing.generation);
}

uint32 timing_id(void) {
  return pg_atomic_read_u32(&Shmem->timing.id);
}

void timing_wakeup(void) {
  Latch* l = Shmem->timing.latch;
  if (l) {
    SetLatch(l);
  }
}

void send_timing_event(uint8 type) {
  if (!Shmem || !is_replay_client() || !timing_running()) {
    return;
  }
  char buf[13];
  uint32 id = (uint32)MyReplayId;
  uint64 ts = (uint64)GetCurrentTimestamp();
  memcpy(buf, &id, 4);
  buf[4] = (char)type;
  memcpy(buf + 5, &ts, 8);
  ring_push(&Shmem->timing.ring, buf, sizeof(buf));
  timing_wakeup();
}

Datum sql_timings_start(__attribute__((unused)) PG_FUNCTION_ARGS) {
  uint32 id = reserve_id("timings", "ptm");
  TimingShared* t = &Shmem->timing;
  pg_atomic_write_u32(&t->id, id);
  pg_atomic_fetch_add_u32(&t->generation, 1);
  pg_atomic_write_u32(&t->running, 1);
  timing_worker_ensure();
  timing_wakeup();
  PG_RETURN_INT32(id);
}

Datum sql_timings_stop(__attribute__((unused)) PG_FUNCTION_ARGS) {
  if (timing_running()) {
    pg_atomic_write_u32(&Shmem->timing.running, 0);
    timing_wakeup();
  }
  PG_RETURN_BOOL(true);
}
