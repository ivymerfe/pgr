#include "shared.h"

#include "miscadmin.h"
#include "port.h"
#include "postmaster/bgworker.h"
#include "postmaster/interrupt.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/proc.h"
#include "utils/timestamp.h"
#include "utils/wait_classes.h"

#include <stdio.h>

#include <zstd.h>

static FILE* File = NULL;
static char Buf[64];
static ZSTD_CCtx* Zctx = NULL;
static char ZOut[256 * 1024];
static uint32 WorkerGeneration = 0;
static TimestampTz BlockStart = 0;

static void z_check(size_t r) {
  if (ZSTD_isError(r)) {
    ereport(ERROR, (errmsg("pgr: zstd error: %s", ZSTD_getErrorName(r))));
  }
}

static void z_emit(const ZSTD_outBuffer* out) {
  if (out->pos > 0 && fwrite(ZOut, 1, out->pos, File) != out->pos) {
    ereport(ERROR, (errmsg("pgr: write failed")));
  }
}

static void z_write(const char* data, size_t len) {
  ZSTD_inBuffer in = {data, len, 0};
  while (in.pos < in.size) {
    ZSTD_outBuffer out = {ZOut, sizeof(ZOut), 0};
    z_check(ZSTD_compressStream(Zctx, &out, &in));
    z_emit(&out);
  }
}

static void z_finish(void) {
  size_t rem;
  do {
    ZSTD_outBuffer out = {ZOut, sizeof(ZOut), 0};
    rem = ZSTD_endStream(Zctx, &out);
    z_check(rem);
    z_emit(&out);
  } while (rem != 0);
}

static void close_file(void) {
  if (File != NULL) {
    z_finish();
    ZSTD_freeCCtx(Zctx);
    Zctx = NULL;
    fclose(File);
    File = NULL;
  }
}

static void open_file(void) {
  close_file();
  SpoofWriteShared* w = &Shmem->spoof.w;
  char name[SPOOF_NAME_LEN];
  SpinLockAcquire(&w->lock);
  strlcpy(name, w->name, sizeof(name));
  SpinLockRelease(&w->lock);

  char path[MAXPGPATH];
  snprintf(path, sizeof(path), "%s/pgr/spoofs/%s.pss", DataDir, name);
  FILE* f = fopen(path, "w");
  if (f == NULL) {
    ereport(ERROR, (errmsg("pgr: could not open file %s", path)));
  }
  ZSTD_CCtx* z = ZSTD_createCCtx();
  if (z == NULL) {
    fclose(f);
    ereport(ERROR, (errmsg("pgr: could not create zstd context")));
  }
  ZSTD_CCtx_setParameter(z, ZSTD_c_compressionLevel, 3);
  Zctx = z;
  File = f;
  BlockStart = 0;
}

static void write_block_end(TimestampTz now) {
  char b[SPOOF_REC_LEN];
  uint32 id = 0;
  int64 v = now;
  b[0] = (char)SpoofBlockEnd;
  memcpy(b + 1, &id, sizeof(id));
  memcpy(b + 5, &v, sizeof(v));
  z_write(b, sizeof(b));
}

static int write_events(void) {
  SpoofWriteShared* w = &Shmem->spoof.w;
  int count = 0;
  uint32 len;
  while (ring_pop(&w->ring, Buf, sizeof(Buf), &len) == RingOk) {
    count++;
    if (File == NULL) {
      continue;
    }
    TimestampTz now = GetCurrentTimestamp();
    if (BlockStart == 0) {
      BlockStart = now;
    } else if (now - BlockStart > SPOOF_BLOCK_US) {
      write_block_end(now);
      BlockStart = now;
    }
    z_write(Buf, len);
  }
  return count;
}

static void worker_cleanup(int code, Datum arg) {
  SpoofWriteShared* w = &Shmem->spoof.w;
  SpinLockAcquire(&w->lock);
  if (w->worker_pid == MyProcPid) {
    w->worker_pid = 0;
    w->latch = NULL;
  }
  SpinLockRelease(&w->lock);
}

static bool worker_try_exit(SpoofWriteShared* w) {
  bool stop;
  SpinLockAcquire(&w->lock);
  stop = pg_atomic_read_u32(&w->running) == 0;
  if (stop) {
    w->worker_pid = 0;
    w->latch = NULL;
  }
  SpinLockRelease(&w->lock);
  return stop;
}

PGDLLEXPORT void spoof_writer_main(Datum main_arg) {
  SpoofWriteShared* w = &Shmem->spoof.w;

  pqsignal(SIGTERM, SignalHandlerForShutdownRequest);
  pqsignal(SIGHUP, SignalHandlerForConfigReload);
  BackgroundWorkerUnblockSignals();

  on_shmem_exit(worker_cleanup, (Datum)0);

  SpinLockAcquire(&w->lock);
  w->worker_pid = MyProcPid;
  w->latch = &MyProc->procLatch;
  SpinLockRelease(&w->lock);

  while (!ShutdownRequestPending) {
    uint32 gen = pg_atomic_read_u32(&w->generation);
    bool running = spoof_recording();
    if (WorkerGeneration != gen) {
      close_file();
      WorkerGeneration = gen;
    } else if (!running && File != NULL) {
      write_events();
      close_file();
    }
    if (running && File == NULL) {
      open_file();
    }
    if (write_events() > 0) {
      pg_usleep(1000);
      continue;
    }
    if (!spoof_recording() && worker_try_exit(w)) {
      close_file();
      return;
    }
    ResetLatch(MyLatch);
    if (write_events() > 0) {
      pg_usleep(1000);
      continue;
    }
    int rc = WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH,
                       1000L, PG_WAIT_EXTENSION);
    if (rc & WL_POSTMASTER_DEATH) {
      break;
    }
    CHECK_FOR_INTERRUPTS();
  }
  write_events();
  close_file();
}

void spoof_writer_ensure(void) {
  SpoofWriteShared* w = &Shmem->spoof.w;
  bool spawn = false;

  SpinLockAcquire(&w->lock);
  if (w->worker_pid == 0) {
    w->worker_pid = -1;
    spawn = true;
  }
  SpinLockRelease(&w->lock);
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
  snprintf(bw.bgw_function_name, BGW_MAXLEN, "spoof_writer_main");
  snprintf(bw.bgw_name, BGW_MAXLEN, "pgr spoof writer");
  snprintf(bw.bgw_type, BGW_MAXLEN, "pgr spoof writer");

  if (!RegisterDynamicBackgroundWorker(&bw, NULL)) {
    pg_atomic_write_u32(&w->running, 0);
    SpinLockAcquire(&w->lock);
    w->worker_pid = 0;
    SpinLockRelease(&w->lock);
    ereport(ERROR, (errmsg("pgr: could not start spoof writer"),
                    errhint("Increase max_worker_processes.")));
  }
}
