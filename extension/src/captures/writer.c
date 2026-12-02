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

static FILE* File = NULL;
static char Buf[1024 * 1024];
static ZSTD_CCtx* Zctx = NULL;
static char ZOut[256 * 1024];
static uint32 WorkerGeneration = 0;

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
  char path[MAXPGPATH];
  snprintf(path, sizeof(path), "%s/pgr/captures/%u.pr", DataDir, capture_id());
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
}

static int write_events(void) {
  CaptureShared* c = &Shmem->capture;
  int count = 0;
  uint32 len;
  while (ring_pop(&c->ring, Buf, sizeof(Buf), &len) == RingOk) {
    count++;
    if (File == NULL) {
      if (Buf[0] != MsgTypeLsn || !capture_running()) {
        continue;
      }
      open_file();
    }
    z_write(Buf, len);
  }
  return count;
}

static void worker_cleanup(int code, Datum arg) {
  CaptureShared* c = &Shmem->capture;
  SpinLockAcquire(&c->lock);
  if (c->worker_pid == MyProcPid) {
    c->worker_pid = 0;
    c->latch = NULL;
  }
  SpinLockRelease(&c->lock);
}

static bool worker_try_exit(CaptureShared* c) {
  bool stop;
  SpinLockAcquire(&c->lock);
  stop = pg_atomic_read_u32(&c->running) == 0;
  if (stop) {
    c->worker_pid = 0;
    c->latch = NULL;
  }
  SpinLockRelease(&c->lock);
  return stop;
}

PGDLLEXPORT void capture_worker_main(Datum main_arg) {
  CaptureShared* c = &Shmem->capture;

  pqsignal(SIGTERM, SignalHandlerForShutdownRequest);
  pqsignal(SIGHUP, SignalHandlerForConfigReload);
  BackgroundWorkerUnblockSignals();

  on_shmem_exit(worker_cleanup, (Datum)0);

  SpinLockAcquire(&c->lock);
  c->worker_pid = MyProcPid;
  c->latch = &MyProc->procLatch;
  SpinLockRelease(&c->lock);

  while (!ShutdownRequestPending) {
    uint32 gen = capture_generation();
    if (WorkerGeneration != gen) {
      close_file();
      WorkerGeneration = gen;
    } else if (!capture_running() && File != NULL) {
      write_events();
      close_file();
    }
    if (write_events() > 0) {
      pg_usleep(1000);
      continue;
    }
    if (!capture_running() && worker_try_exit(c)) {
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

void capture_worker_ensure(void) {
  CaptureShared* c = &Shmem->capture;
  bool spawn = false;

  SpinLockAcquire(&c->lock);
  if (c->worker_pid == 0) {
    c->worker_pid = -1;
    spawn = true;
  }
  SpinLockRelease(&c->lock);
  if (!spawn) {
    return;
  }

  BackgroundWorker w;
  memset(&w, 0, sizeof(w));
  w.bgw_flags = BGWORKER_SHMEM_ACCESS;
  w.bgw_start_time = BgWorkerStart_ConsistentState;
  w.bgw_restart_time = BGW_NEVER_RESTART;
  w.bgw_main_arg = (Datum)0;
  w.bgw_notify_pid = 0;
  snprintf(w.bgw_library_name, BGW_MAXLEN, "pgr");
  snprintf(w.bgw_function_name, BGW_MAXLEN, "capture_worker_main");
  snprintf(w.bgw_name, BGW_MAXLEN, "pgr capture");
  snprintf(w.bgw_type, BGW_MAXLEN, "pgr capture");

  if (!RegisterDynamicBackgroundWorker(&w, NULL)) {
    pg_atomic_write_u32(&c->running, 0);
    SpinLockAcquire(&c->lock);
    c->worker_pid = 0;
    SpinLockRelease(&c->lock);
    ereport(ERROR, (errmsg("pgr: could not start capture worker"),
                    errhint("Increase max_worker_processes.")));
  }
}
