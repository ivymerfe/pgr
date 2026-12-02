#include "modules/spoof.h"

#include "fmgr.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "storage/fd.h"
#include "utils/builtins.h"
#include "utils/memutils.h"

#include <sys/stat.h>

#include "client_info.h"
#include "modules/capture.h"
#include "shared.h"

PG_FUNCTION_INFO_V1(sql_spoof_record_start);
PG_FUNCTION_INFO_V1(sql_spoof_record_stop);
PG_FUNCTION_INFO_V1(sql_spoof_replay_start);
PG_FUNCTION_INFO_V1(sql_spoof_replay_stop);

static StringInfoData Pend;
static bool PendInit = false;

void spoof_shared_init(SpoofShared* s) {
  SpoofWriteShared* w = &s->w;
  SpinLockInit(&w->lock);
  w->worker_pid = 0;
  w->latch = NULL;
  pg_atomic_init_u32(&w->running, 0);
  pg_atomic_init_u32(&w->generation, 0);
  w->by_capture = false;
  w->name[0] = '\0';
  ring_init(&w->ring);

  SpoofReadShared* r = &s->r;
  SpinLockInit(&r->lock);
  r->worker_pid = 0;
  r->latch = NULL;
  pg_atomic_init_u32(&r->active, 0);
  r->name[0] = '\0';
  r->free_head = SPOOF_NIL;
}

void spoof_path(const char* name, char* out, size_t n) {
  if (name[0] == '\0' || strlen(name) >= SPOOF_NAME_LEN ||
      strchr(name, '/') != NULL || strcmp(name, ".") == 0 ||
      strcmp(name, "..") == 0) {
    ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                    errmsg("pgr: invalid spoof file name")));
  }
  snprintf(out, n, "pgr/spoofs/%s.pss", name);
}

static void encode_rec(char* b, uint8 type, uint32 client, int64 value) {
  b[0] = (char)type;
  memcpy(b + 1, &client, sizeof(client));
  memcpy(b + 5, &value, sizeof(value));
}

static void writer_wakeup(void) {
  Latch* l = Shmem->spoof.w.latch;
  if (l) {
    SetLatch(l);
  }
}

static void reader_wakeup(void) {
  Latch* l = Shmem->spoof.r.latch;
  if (l) {
    SetLatch(l);
  }
}

bool spoof_recording(void) {
  return pg_atomic_read_u32(&Shmem->spoof.w.running) != 0;
}

bool spoof_writer_name(char* out) {
  SpoofWriteShared* w = &Shmem->spoof.w;
  if (!spoof_recording()) {
    return false;
  }
  SpinLockAcquire(&w->lock);
  strlcpy(out, w->name, SPOOF_NAME_LEN);
  SpinLockRelease(&w->lock);
  return true;
}

static void push_rec(const char* b) {
  if (!ring_push(&Shmem->spoof.w.ring, b, SPOOF_REC_LEN)) {
    ereport(WARNING, (errmsg("pgr: spoof channel full, record dropped")));
  }
  writer_wakeup();
}

static void pending_add(const char* b) {
  if (!PendInit) {
    MemoryContext old = MemoryContextSwitchTo(TopMemoryContext);
    initStringInfo(&Pend);
    MemoryContextSwitchTo(old);
    PendInit = true;
  }
  if (Pend.len + SPOOF_REC_LEN > SPOOF_PEND_LIMIT) {
    return;
  }
  appendBinaryStringInfo(&Pend, b, SPOOF_REC_LEN);
}

void spoof_pending_reset(void) {
  if (PendInit) {
    resetStringInfo(&Pend);
  }
}

void spoof_pending_flush(void) {
  if (PendInit) {
    for (int pos = 0; pos + SPOOF_REC_LEN <= Pend.len; pos += SPOOF_REC_LEN) {
      push_rec(Pend.data + pos);
    }
  }
  spoof_pending_reset();
}

void spoof_record(uint8 kind, TimestampTz value) {
  if (!spoof_recording()) {
    return;
  }
  int sink = capture_ts_sink();
  if (sink == CapSinkNone) {
    return;
  }
  char b[SPOOF_REC_LEN];
  encode_rec(b, kind + 1, MyClientId, value);
  if (sink == CapSinkLive) {
    push_rec(b);
  } else {
    pending_add(b);
  }
}

static void record_begin(const char* name, bool by_capture) {
  SpoofWriteShared* w = &Shmem->spoof.w;
  SpinLockAcquire(&w->lock);
  strlcpy(w->name, name, sizeof(w->name));
  w->by_capture = by_capture;
  SpinLockRelease(&w->lock);
  pg_atomic_fetch_add_u32(&w->generation, 1);
  pg_atomic_write_u32(&w->running, 1);
  spoof_writer_ensure();
  writer_wakeup();
}

static void record_end(void) {
  if (spoof_recording()) {
    pg_atomic_write_u32(&Shmem->spoof.w.running, 0);
    writer_wakeup();
  }
}

void spoof_capture_begin(void) {
  uint32 id = reserve_id("spoofs", "pss");
  char name[SPOOF_NAME_LEN];
  snprintf(name, sizeof(name), "%u", id);
  record_begin(name, true);
}

void spoof_capture_end(void) {
  SpoofWriteShared* w = &Shmem->spoof.w;
  bool by_capture;
  SpinLockAcquire(&w->lock);
  by_capture = w->by_capture;
  SpinLockRelease(&w->lock);
  if (by_capture) {
    record_end();
  }
}

static void read_reset(SpoofReadShared* r) {
  for (uint32 i = 0; i < SPOOF_POOL; i++) {
    r->nodes[i].next = i + 1 < SPOOF_POOL ? i + 1 : SPOOF_NIL;
  }
  r->free_head = 0;
  for (int c = 0; c < SPOOF_MAX_CLIENTS; c++) {
    for (int k = 0; k < 3; k++) {
      r->queues[c][k].head = SPOOF_NIL;
      r->queues[c][k].tail = SPOOF_NIL;
    }
  }
  r->live[0] = r->live[1] = r->live[2] = 0;
}

TimestampTz spoof_replay_get(TimestampFuncKind kind, TimestampTz value) {
  SpoofReadShared* r = &Shmem->spoof.r;
  uint32 client = (uint32)MyReplayId;
  if (pg_atomic_read_u32(&r->active) == 0 || client >= SPOOF_MAX_CLIENTS) {
    return value;
  }
  SpinLockAcquire(&r->lock);
  SpoofQueue* q = &r->queues[client][kind];
  if (q->head == SPOOF_NIL) {
    SpinLockRelease(&r->lock);
    return value;
  }
  uint32 i = q->head;
  SpoofNode* n = &r->nodes[i];
  int64 v = n->value;
  q->head = n->next;
  if (q->head == SPOOF_NIL) {
    q->tail = SPOOF_NIL;
  }
  r->live[n->block % 3]--;
  n->next = r->free_head;
  r->free_head = i;
  SpinLockRelease(&r->lock);
  return v;
}

Datum sql_spoof_record_start(PG_FUNCTION_ARGS) {
  char* name = text_to_cstring(PG_GETARG_TEXT_PP(0));
  char path[MAXPGPATH];
  struct stat st;
  spoof_path(name, path, sizeof(path));
  MakePGDirectory("pgr");
  MakePGDirectory("pgr/spoofs");
  if (stat(path, &st) == 0) {
    ereport(ERROR, (errcode(ERRCODE_DUPLICATE_FILE),
                    errmsg("pgr: \"%s\" already exists", path)));
  }
  record_begin(name, false);
  PG_RETURN_BOOL(true);
}

Datum sql_spoof_record_stop(__attribute__((unused)) PG_FUNCTION_ARGS) {
  record_end();
  PG_RETURN_BOOL(true);
}

Datum sql_spoof_replay_start(PG_FUNCTION_ARGS) {
  char* name = text_to_cstring(PG_GETARG_TEXT_PP(0));
  char path[MAXPGPATH];
  struct stat st;
  spoof_path(name, path, sizeof(path));
  if (stat(path, &st) != 0) {
    ereport(ERROR, (errcode_for_file_access(),
                    errmsg("pgr: cannot open \"%s\": %m", path)));
  }
  SpoofReadShared* r = &Shmem->spoof.r;
  bool busy;
  SpinLockAcquire(&r->lock);
  busy = r->worker_pid != 0 || pg_atomic_read_u32(&r->active) != 0;
  SpinLockRelease(&r->lock);
  if (busy) {
    ereport(ERROR, (errmsg("pgr: spoof replay is already active")));
  }
  strlcpy(r->name, name, sizeof(r->name));
  read_reset(r);
  pg_atomic_write_u32(&r->active, 1);
  spoof_reader_ensure();
  reader_wakeup();
  PG_RETURN_BOOL(true);
}

Datum sql_spoof_replay_stop(__attribute__((unused)) PG_FUNCTION_ARGS) {
  SpoofReadShared* r = &Shmem->spoof.r;
  pg_atomic_write_u32(&r->active, 0);
  reader_wakeup();
  for (int i = 0; i < 5000; i++) {
    int pid;
    SpinLockAcquire(&r->lock);
    pid = r->worker_pid;
    SpinLockRelease(&r->lock);
    if (pid == 0) {
      break;
    }
    pg_usleep(1000);
    CHECK_FOR_INTERRUPTS();
  }
  PG_RETURN_BOOL(true);
}
