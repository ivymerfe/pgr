#include "modules/capture.h"

#include "access/xact.h"
#include "access/xlog.h"
#include "fmgr.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "modules/spoof.h"
#include "portability/instr_time.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/timestamp.h"

#include "client_info.h"
#include "modules/session.h"
#include "modules/stats.h"
#include "shared.h"

#define TX_BUF_LIMIT (64 * 1024 * 1024)
#define DURATION_OFFSET (sizeof(uint8_t) + sizeof(uint32_t) + sizeof(uint64_t))

typedef struct {
  char* data;
  size_t cap;
  size_t pos;
  bool overflow;
} CapBuf;

bool CaptureLive = false;
uint32 MyCaptureGen = 0;
uint32 MyClientId = 0;

static char CmdData[1024 * 1024];
static char MsgData[4096];
static CapBuf CmdBuf = {CmdData, sizeof(CmdData), 0, false};
static CapBuf MsgBuf = {MsgData, sizeof(MsgData), 0, false};

static bool CmdPending = false;
static instr_time CmdStart;
static uint32 CmdGen = 0;

static StringInfoData TxBuf;
static bool TxBufInit = false;
static bool TxBufOverflow = false;

static bool TxOpen = false;
static uint32 TxGen = 0;
static bool TxCaptured = false;
static bool SkipSnap = false;
static int LastTxStatementCount = 0;
static char CapDir[32];
static char CapFile[32];

PG_FUNCTION_INFO_V1(sql_capture_start);
PG_FUNCTION_INFO_V1(sql_capture_stop);

void capture_shared_init(CaptureShared* c) {
  pg_atomic_init_u32(&c->id, 0);
  pg_atomic_init_u32(&c->running, 0);
  pg_atomic_init_u32(&c->generation, 0);
  SpinLockInit(&c->lock);
  c->worker_pid = 0;
  c->latch = NULL;
  pg_atomic_init_u32(&c->next_client_id, 0);
  pg_atomic_init_u32(&c->wal_ready, 0);
  SpinLockInit(&c->xlock);
  c->open_xacts = 0;
  c->pending_xacts = 0;
  ring_init(&c->ring);
}

bool capture_running(void) {
  return pg_atomic_read_u32(&Shmem->capture.running) != 0;
}

uint32 capture_generation(void) {
  return pg_atomic_read_u32(&Shmem->capture.generation);
}

uint32 capture_id(void) {
  return pg_atomic_read_u32(&Shmem->capture.id);
}

void capture_wakeup(void) {
  Latch* l = Shmem->capture.latch;
  if (l) {
    SetLatch(l);
  }
}

static bool capture_push(const char* data, size_t len) {
  bool ok = ring_push(&Shmem->capture.ring, data, len);
  capture_wakeup();
  return ok;
}

static void cap_raw(CapBuf* b, const void* data, size_t len) {
  if (b->overflow || b->pos + len > b->cap) {
    b->overflow = true;
    return;
  }
  memcpy(b->data + b->pos, data, len);
  b->pos += len;
}

static void cap_u8(CapBuf* b, uint8_t v) {
  cap_raw(b, &v, sizeof(v));
}

static void cap_u16(CapBuf* b, uint16_t v) {
  cap_raw(b, &v, sizeof(v));
}

static void cap_u32(CapBuf* b, uint32_t v) {
  cap_raw(b, &v, sizeof(v));
}

static void cap_u64(CapBuf* b, uint64_t v) {
  cap_raw(b, &v, sizeof(v));
}

static void cap_bytes(CapBuf* b, const char* data, uint32_t len) {
  cap_u32(b, len);
  cap_raw(b, data, len);
}

static void cap_str(CapBuf* b, const char* str) {
  cap_bytes(b, str, strlen(str));
}

static void cap_begin(CapBuf* b, uint8_t type) {
  b->pos = 0;
  b->overflow = false;
  cap_u8(b, type);
  cap_u32(b, MyClientId);
  cap_u64(b, GetCurrentTimestamp());
  cap_u32(b, 0);
}

static void cmd_begin(uint8_t type) {
  cap_begin(&CmdBuf, type);
  INSTR_TIME_SET_CURRENT(CmdStart);
  CmdGen = MyCaptureGen;
  CmdPending = true;
}

static void txbuf_add(const char* data, size_t len) {
  if (!TxBufInit) {
    MemoryContext old = MemoryContextSwitchTo(TopMemoryContext);
    initStringInfo(&TxBuf);
    MemoryContextSwitchTo(old);
    TxBufInit = true;
  }
  if (TxBufOverflow) {
    return;
  }
  if (TxBuf.len + len + sizeof(uint32_t) > TX_BUF_LIMIT) {
    TxBufOverflow = true;
    return;
  }
  uint32_t l = (uint32_t)len;
  appendBinaryStringInfo(&TxBuf, (char*)&l, sizeof(l));
  appendBinaryStringInfo(&TxBuf, data, len);
}

static void txbuf_reset(void) {
  spoof_pending_reset();
  TxBufOverflow = false;
  if (!TxBufInit) {
    return;
  }
  if (TxBuf.maxlen > 16 * 1024 * 1024) {
    pfree(TxBuf.data);
    TxBufInit = false;
  } else {
    resetStringInfo(&TxBuf);
  }
}

static void deliver(CapBuf* b) {
  if (b->overflow) {
    ereport(WARNING, (errmsg("pgr: capture message dropped, too large")));
  } else if (b->pos > 0) {
    if (CaptureLive) {
      if (!capture_push(b->data, b->pos)) {
        ereport(WARNING,
                (errmsg("pgr: capture channel full, message dropped")));
      }
    } else {
      txbuf_add(b->data, b->pos);
    }
  }
  b->pos = 0;
  b->overflow = false;
}

void capture_cmd_end(void) {
  if (!CmdPending) {
    return;
  }
  CmdPending = false;
  if (!capture_running() || CmdGen != capture_generation()) {
    return;
  }
  if (!CaptureLive && !TxOpen) {
    return;
  }
  instr_time d;
  INSTR_TIME_SET_CURRENT(d);
  INSTR_TIME_SUBTRACT(d, CmdStart);
  uint64 us = INSTR_TIME_GET_MICROSEC(d);
  uint32_t v = us > UINT32_MAX ? UINT32_MAX : (uint32_t)us;
  memcpy(CmdBuf.data + DURATION_OFFSET, &v, sizeof(v));
  deliver(&CmdBuf);
}

static void capture_lsn(uint64_t lsn) {
  char dir[32];
  char spoof[SPOOF_NAME_LEN];
  snprintf(dir, sizeof(dir), "%u", capture_id());
  if (!spoof_writer_name(spoof)) {
    spoof[0] = '\0';
  }
  cap_begin(&MsgBuf, MsgTypeLsn);
  cap_u64(&MsgBuf, lsn);
  cap_str(&MsgBuf, dir);
  cap_str(&MsgBuf, spoof);
  if (!capture_push(MsgBuf.data, MsgBuf.pos)) {
    ereport(WARNING, (errmsg("pgr: capture channel full, failed to send lsn")));
  }
  MsgBuf.pos = 0;
  MsgBuf.overflow = false;
}

static void go_live(void) {
  bool ok = session_active();
  session_stop();

  CaptureLive = true;
  cap_begin(&MsgBuf, MsgTypeConnect);
  cap_str(&MsgBuf, ok ? CapFile : "");
  deliver(&MsgBuf);

  if (TxBufInit && TxBufOverflow) {
    ereport(WARNING, (errmsg("pgr: pending transaction too large, dropped")));
  } else if (TxBufInit) {
    size_t pos = 0;
    while (pos < (size_t)TxBuf.len) {
      uint32_t l;
      memcpy(&l, TxBuf.data + pos, sizeof(l));
      pos += sizeof(l);
      if (!capture_push(TxBuf.data + pos, l)) {
        ereport(WARNING,
                (errmsg("pgr: capture channel full while writing pending tx")));
      }
      pos += l;
    }
  }
  spoof_pending_flush();
  txbuf_reset();
  stats_add_statements(LastTxStatementCount);
}

void capture_simple_query(const char* query) {
  cmd_begin(MsgTypeSimpleQuery);
  cap_str(&CmdBuf, query);
}

void capture_parse(const char* stmt_name,
                   const char* query,
                   Oid* types,
                   int n) {
  cmd_begin(MsgTypeParse);
  cap_str(&CmdBuf, stmt_name ? stmt_name : "");
  cap_str(&CmdBuf, query);
  cap_u16(&CmdBuf, n);
  for (int i = 0; i < n; i++) {
    cap_u32(&CmdBuf, types ? types[i] : 0);
  }
}

void capture_bind(const char* portal,
                  const char* stmt,
                  int nrf,
                  int16* rf,
                  int np,
                  ParamListInfo params) {
  cmd_begin(MsgTypeBind);
  cap_str(&CmdBuf, portal ? portal : "");
  cap_str(&CmdBuf, stmt ? stmt : "");
  cap_u16(&CmdBuf, nrf);
  for (int i = 0; i < nrf; i++) {
    cap_u16(&CmdBuf, (uint16_t)rf[i]);
  }
  if (!params) {
    np = 0;
  }
  cap_u16(&CmdBuf, np);
  for (int i = 0; i < np; i++) {
    ParamExternData* p = &params->params[i];
    cap_u32(&CmdBuf, p->ptype);
    if (p->isnull) {
      cap_u32(&CmdBuf, UINT32_MAX);
      continue;
    }
    Oid outfunc;
    bool isvarlena;
    getTypeOutputInfo(p->ptype, &outfunc, &isvarlena);
    char* s = OidOutputFunctionCall(outfunc, p->value);
    cap_bytes(&CmdBuf, s, strlen(s));
    pfree(s);
  }
}

void capture_execute(const char* portal, long max_rows) {
  cmd_begin(MsgTypeExecute);
  cap_str(&CmdBuf, portal ? portal : "");
  cap_u64(&CmdBuf, (uint64_t)(int64_t)max_rows);
}

void capture_close(int close_type, const char* target) {
  cmd_begin(MsgTypeClose);
  cap_u8(&CmdBuf, (uint8_t)close_type);
  cap_str(&CmdBuf, target ? target : "");
}

void capture_sync(void) {
  cmd_begin(MsgTypeSync);
}

static uint32 tx_enter_shared(void) {
  CaptureShared* c = &Shmem->capture;
  uint32 gen;
  SpinLockAcquire(&c->xlock);
  c->open_xacts += 1;
  gen = capture_running() ? capture_generation() : 0;
  SpinLockRelease(&c->xlock);
  return gen;
}

static void tx_leave_shared(uint32 gen) {
  CaptureShared* c = &Shmem->capture;

  SpinLockAcquire(&c->xlock);
  c->open_xacts -= 1;
  if (capture_running() && gen != capture_generation() &&
      c->pending_xacts > 0) {
    c->pending_xacts -= 1;
    if (c->pending_xacts == 0) {
      capture_lsn(GetXLogInsertRecPtr());
      pg_atomic_write_u32(&c->wal_ready, 1);
    }
  }
  SpinLockRelease(&c->xlock);
}

int capture_ts_sink(void) {
  if (ClientIsPsql || !capture_running() ||
      MyCaptureGen != capture_generation()) {
    return CapSinkNone;
  }
  if (CaptureLive) {
    return CapSinkLive;
  }
  return TxOpen ? CapSinkBuffered : CapSinkNone;
}

bool capture_gate(void) {
  if (MyBackendType != B_BACKEND || ClientIsPsql) {
    return false;
  }
  if (!TxOpen && IsTransactionState()) {
    TxGen = tx_enter_shared();
    TxOpen = true;
    TxCaptured = false;
    if (!CaptureLive) {
      txbuf_reset();
      LastTxStatementCount = 0;
    }
  }
  if (!capture_running()) {
    return false;
  }
  if (TxOpen && TxGen != capture_generation()) {
    return false;
  }
  uint32 gen = capture_generation();
  if (MyCaptureGen != gen) {
    session_stop();
    txbuf_reset();
    LastTxStatementCount = 0;
    CaptureLive = false;
    MyCaptureGen = gen;
    MyClientId = pg_atomic_fetch_add_u32(&Shmem->capture.next_client_id, 1);
    snprintf(CapDir, sizeof(CapDir), "%u", capture_id());
    snprintf(CapFile, sizeof(CapFile), "%u.pgs", MyClientId);
    SkipSnap =
        StatementIndex <= 1 && pg_atomic_read_u32(&Shmem->capture.wal_ready);
  }
  LastTxStatementCount += 1;
  if (!CaptureLive && !TxOpen) {
    return false;
  }
  if (!CaptureLive && !TxCaptured) {
    if (SkipSnap) {
      SkipSnap = false;
      session_stop();
    } else {
      session_start(CapDir, CapFile);
    }
  }
  if (!CaptureLive && pg_atomic_read_u32(&Shmem->capture.wal_ready)) {
    go_live();
  }
  if (TxOpen) {
    TxCaptured = true;
  }
  return true;
}

void capture_tx_finish(bool committed) {
  (void)committed;
  if (!TxOpen) {
    return;
  }
  TxOpen = false;
  tx_leave_shared(TxGen);
  if (TxCaptured && capture_running() && MyCaptureGen == capture_generation()) {
    if (!CaptureLive && pg_atomic_read_u32(&Shmem->capture.wal_ready)) {
      go_live();
    }
  }
  if (!CaptureLive) {
    txbuf_reset();
    LastTxStatementCount = 0;
  }
  TxCaptured = false;
}

void capture_exit(void) {
  if (!CaptureLive || !capture_running() ||
      MyCaptureGen != capture_generation()) {
    return;
  }
  cap_begin(&MsgBuf, MsgTypeDisconnect);
  deliver(&MsgBuf);
  if (session_debug_enabled()) {
    char file[64];
    snprintf(file, sizeof(file), "%u.pgs", MyClientId);
    session_start("debug_capture", file);
    session_stop();
  }
}

static uint32 capture_start(bool record_spoof) {
  uint32 id = reserve_id("captures", "pr");
  CaptureShared* c = &Shmem->capture;

  if (record_spoof) {
    spoof_capture_begin();
  }

  SpinLockAcquire(&c->xlock);
  pg_atomic_write_u32(&c->wal_ready, 0);
  pg_atomic_write_u32(&c->next_client_id, 0);
  c->pending_xacts = c->open_xacts;
  pg_atomic_write_u32(&c->id, id);
  pg_atomic_fetch_add_u32(&c->generation, 1);
  pg_atomic_write_u32(&c->running, 1);
  if (c->pending_xacts == 0) {
    capture_lsn(GetXLogInsertRecPtr());
    pg_atomic_write_u32(&c->wal_ready, 1);
  }
  SpinLockRelease(&c->xlock);

  capture_worker_ensure();
  capture_wakeup();
  return id;
}

Datum sql_capture_start(PG_FUNCTION_ARGS) {
  bool record_spoof = !PG_ARGISNULL(1) && PG_GETARG_BOOL(1);
  uint32 id = capture_start(record_spoof);
  if (!PG_ARGISNULL(0) && PG_GETARG_BOOL(0)) {
    reset_stats();
  }
  PG_RETURN_INT32(id);
}

Datum sql_capture_stop(__attribute__((unused)) PG_FUNCTION_ARGS) {
  if (capture_running()) {
    pg_atomic_write_u32(&Shmem->capture.running, 0);
    capture_wakeup();
  }
  spoof_capture_end();
  PG_RETURN_BOOL(true);
}
