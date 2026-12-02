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
} TimingShared;

void timing_shared_init(TimingShared* t);
bool timing_running(void);
uint32 timing_generation(void);
uint32 timing_id(void);
void timing_wakeup(void);
void timing_worker_ensure(void);

void send_timing_event(uint8 type);
