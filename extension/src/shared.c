#include "shared.h"

SharedMemory* Shmem = NULL;

void shmem_init(void) {
  capture_shared_init(&Shmem->capture);
  timing_shared_init(&Shmem->timing);
  trace_shared_init(&Shmem->trace);
  session_shared_init(&Shmem->session);
  stats_init(&Shmem->stats);
}
