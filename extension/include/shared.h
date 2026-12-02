#pragma once

#include "modules/capture.h"
#include "modules/session.h"
#include "modules/spoof.h"
#include "modules/stats.h"
#include "modules/timing.h"
#include "modules/trace.h"

typedef struct {
  CaptureShared capture;
  TimingShared timing;
  TraceShared trace;
  SessionShared session;
  SpoofShared spoof;
  StatsShared stats;
} SharedMemory;

extern SharedMemory* Shmem;

void shmem_init(void);
