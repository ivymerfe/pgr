#pragma once

#include "common.h"
#include "ring.h"

#include "storage/latch.h"
#include "storage/spin.h"

typedef struct {
  pg_atomic_uint32 id;
  pg_atomic_uint32 running;
  pg_atomic_uint32 generation;
  slock_t lock;
  int worker_pid;
  Latch* latch;
  MpscRing ring;
} TraceShared;

void trace_shared_init(TraceShared* t);
bool trace_running(void);
uint32 trace_generation(void);
uint32 trace_id(void);
void trace_wakeup(void);
void trace_worker_ensure(void);

void send_trace_event(char event_type, uint32 duration_us);
void trace_begin(void);
void trace_end(char event_type);
