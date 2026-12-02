#include "hooks.h"

#include "miscadmin.h"
#include "storage/ipc.h"
#include "storage/shmem.h"

#include "shared.h"

static shmem_request_hook_type prev_request = NULL;
static shmem_startup_hook_type prev_startup = NULL;

static void pgr_shmem_request_hook(void) {
  if (prev_request) {
    prev_request();
  }
  RequestAddinShmemSpace(MAXALIGN(sizeof(SharedMemory)));
}

static void pgr_shmem_startup_hook(void) {
  if (prev_startup) {
    prev_startup();
  }
  bool found;
  Shmem = (SharedMemory*)ShmemInitStruct("pgr", sizeof(SharedMemory), &found);
  if (!found) {
    shmem_init();
  }
}

void hook_shmem_install(void) {
  prev_request = shmem_request_hook;
  shmem_request_hook = pgr_shmem_request_hook;
  prev_startup = shmem_startup_hook;
  shmem_startup_hook = pgr_shmem_startup_hook;
}
