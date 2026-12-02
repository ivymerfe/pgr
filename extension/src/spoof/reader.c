#include "shared.h"

#include "miscadmin.h"
#include "port.h"
#include "postmaster/bgworker.h"
#include "postmaster/interrupt.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/proc.h"
#include "utils/wait_classes.h"

#include <stdio.h>

#include <zstd.h>

static FILE* ReadFile = NULL;
static ZSTD_DCtx* Dctx = NULL;
static char ZIn[128 * 1024];
static ZSTD_inBuffer In = {ZIn, 0, 0};

static size_t z_read(void* p, size_t n) {
  ZSTD_outBuffer out = {p, n, 0};
  while (out.pos < n) {
    if (In.pos == In.size) {
      In.size = fread(ZIn, 1, sizeof(ZIn), ReadFile);
      In.pos = 0;
      if (In.size == 0) {
        break;
      }
    }
    size_t r = ZSTD_decompressStream(Dctx, &out, &In);
    if (ZSTD_isError(r)) {
      ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED),
                      errmsg("pgr: zstd error: %s", ZSTD_getErrorName(r))));
    }
  }
  return out.pos;
}

static bool insert(SpoofReadShared* r,
                   uint32 seq,
                   uint32 client,
                   uint8 kind,
                   int64 value) {
  bool ok = false;
  SpinLockAcquire(&r->lock);
  if (r->live[(seq + 1) % 3] == 0 && r->free_head != SPOOF_NIL) {
    uint32 i = r->free_head;
    SpoofNode* n = &r->nodes[i];
    r->free_head = n->next;
    n->value = value;
    n->next = SPOOF_NIL;
    n->block = seq;
    SpoofQueue* q = &r->queues[client][kind];
    if (q->head == SPOOF_NIL) {
      q->head = i;
    } else {
      r->nodes[q->tail].next = i;
    }
    q->tail = i;
    r->live[seq % 3]++;
    ok = true;
  }
  SpinLockRelease(&r->lock);
  return ok;
}

static void worker_cleanup(int code, Datum arg) {
  SpoofReadShared* r = &Shmem->spoof.r;
  SpinLockAcquire(&r->lock);
  if (r->worker_pid == MyProcPid) {
    r->worker_pid = 0;
    r->latch = NULL;
  }
  SpinLockRelease(&r->lock);
}

PGDLLEXPORT void spoof_reader_main(Datum main_arg) {
  SpoofReadShared* r = &Shmem->spoof.r;
  char name[SPOOF_NAME_LEN];

  pqsignal(SIGTERM, SignalHandlerForShutdownRequest);
  pqsignal(SIGHUP, SignalHandlerForConfigReload);
  BackgroundWorkerUnblockSignals();

  on_shmem_exit(worker_cleanup, (Datum)0);

  SpinLockAcquire(&r->lock);
  r->worker_pid = MyProcPid;
  r->latch = &MyProc->procLatch;
  strlcpy(name, r->name, sizeof(name));
  SpinLockRelease(&r->lock);

  char path[MAXPGPATH];
  snprintf(path, sizeof(path), "%s/pgr/spoofs/%s.pss", DataDir, name);
  ReadFile = fopen(path, "rb");
  if (ReadFile == NULL) {
    ereport(ERROR, (errmsg("pgr: could not open file %s", path)));
  }
  Dctx = ZSTD_createDCtx();
  if (Dctx == NULL) {
    fclose(ReadFile);
    ReadFile = NULL;
    ereport(ERROR, (errmsg("pgr: could not create zstd context")));
  }

  uint32 seq = 0;
  bool pending = false;
  char rec[SPOOF_REC_LEN];
  uint8 type = 0;
  uint32 client = 0;
  int64 value = 0;

  while (!ShutdownRequestPending && pg_atomic_read_u32(&r->active) != 0) {
    if (!pending) {
      if (z_read(rec, SPOOF_REC_LEN) != SPOOF_REC_LEN) {
        break;
      }
      type = (uint8)rec[0];
      memcpy(&client, rec + 1, sizeof(client));
      memcpy(&value, rec + 5, sizeof(value));
      if (type == SpoofBlockEnd) {
        seq++;
        continue;
      }
      if (type < SpoofTx || type > SpoofClock ||
          client >= SPOOF_MAX_CLIENTS) {
        continue;
      }
      pending = true;
    }
    if (insert(r, seq, client, type - 1, value)) {
      pending = false;
      continue;
    }
    ResetLatch(MyLatch);
    WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 5L,
              PG_WAIT_EXTENSION);
    CHECK_FOR_INTERRUPTS();
  }

  ZSTD_freeDCtx(Dctx);
  Dctx = NULL;
  fclose(ReadFile);
  ReadFile = NULL;
}

void spoof_reader_ensure(void) {
  SpoofReadShared* r = &Shmem->spoof.r;
  bool spawn = false;

  SpinLockAcquire(&r->lock);
  if (r->worker_pid == 0) {
    r->worker_pid = -1;
    spawn = true;
  }
  SpinLockRelease(&r->lock);
  if (!spawn) {
    return;
  }

  BackgroundWorker bw;
  memset(&bw, 0, sizeof(bw));
  bw.bgw_flags = BGWORKER_SHMEM_ACCESS;
  bw.bgw_start_time = BgWorkerStart_ConsistentState;
  bw.bgw_restart_time = BGW_NEVER_RESTART;
  bw.bgw_main_arg = (Datum)0;
  bw.bgw_notify_pid = 0;
  snprintf(bw.bgw_library_name, BGW_MAXLEN, "pgr");
  snprintf(bw.bgw_function_name, BGW_MAXLEN, "spoof_reader_main");
  snprintf(bw.bgw_name, BGW_MAXLEN, "pgr spoof reader");
  snprintf(bw.bgw_type, BGW_MAXLEN, "pgr spoof reader");

  if (!RegisterDynamicBackgroundWorker(&bw, NULL)) {
    pg_atomic_write_u32(&r->active, 0);
    SpinLockAcquire(&r->lock);
    r->worker_pid = 0;
    SpinLockRelease(&r->lock);
    ereport(ERROR, (errmsg("pgr: could not start spoof reader"),
                    errhint("Increase max_worker_processes.")));
  }
}
