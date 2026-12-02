#include "modules/session.h"

#include "access/table.h"
#include "access/xact.h"
#include "commands/copy.h"
#include "commands/prepare.h"
#include "executor/spi.h"
#include "fmgr.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "nodes/makefuncs.h"
#include "parser/parse_node.h"
#include "utils/builtins.h"
#include "utils/guc_tables.h"
#include "utils/hsearch.h"
#include "utils/memutils.h"
#include "utils/plancache.h"
#include "utils/snapmgr.h"

#include <zstd.h>

#define SQL_ALL                                                       \
  "SELECT t.relid, t.table_name, t.columns_ddl, t.post_ddl, "         \
  "c.relfilenode FROM pgr.ttdescribe() t JOIN pg_class c ON c.oid = " \
  "t.relid"

#define KeyLen 128
#define ChunkSize (1024 * 1024)

PG_FUNCTION_INFO_V1(sql_session_dump);

typedef struct {
  char key[KeyLen];
  char* data;
  uint32 len;
  bool seen;
} Kv;

static FILE* SessionFile = NULL;
static char SessionPath[MAXPGPATH];
static ZSTD_CCtx* Zctx = NULL;
static char ZOut[128 * 1024];
static bool FrameOpen = false;

static MemoryContext StateCxt = NULL;
static HTAB* Gucs = NULL;
static HTAB* Preps = NULL;
static HTAB* Tables = NULL;
static HTAB* Dirty = NULL;
static HTAB* Pending = NULL;
static StringInfoData ChunkBuf;

static const char* nz(const char* s) {
  return s ? s : "";
}

static void z_check(size_t r) {
  if (ZSTD_isError(r)) {
    ereport(ERROR, (errmsg("pgr: zstd error: %s", ZSTD_getErrorName(r))));
  }
}

static void z_emit(const ZSTD_outBuffer* out) {
  if (out->pos > 0 && fwrite(ZOut, 1, out->pos, SessionFile) != out->pos) {
    ereport(ERROR,
            (errcode_for_file_access(), errmsg("pgr: write failed: %m")));
  }
}

static void z_write(const void* data, size_t len) {
  FrameOpen = true;
  ZSTD_inBuffer in = {data, len, 0};
  while (in.pos < in.size) {
    ZSTD_outBuffer out = {ZOut, sizeof(ZOut), 0};
    z_check(ZSTD_compressStream(Zctx, &out, &in));
    z_emit(&out);
  }
}

static void z_finish(void) {
  if (!FrameOpen) {
    return;
  }
  size_t rem;
  do {
    ZSTD_outBuffer out = {ZOut, sizeof(ZOut), 0};
    rem = ZSTD_endStream(Zctx, &out);
    z_check(rem);
    z_emit(&out);
  } while (rem != 0);
  FrameOpen = false;
  fflush(SessionFile);
}

static void put_rec(uint8 type, StringInfo b) {
  uint32 len = b ? (uint32)b->len : 0;
  z_write(&type, sizeof(type));
  z_write(&len, sizeof(len));
  if (len) {
    z_write(b->data, len);
  }
}

static void sb_raw(StringInfo b, const void* p, size_t n) {
  appendBinaryStringInfo(b, p, n);
}

static void sb_u8(StringInfo b, uint8 v) {
  sb_raw(b, &v, sizeof(v));
}

static void sb_u16(StringInfo b, uint16 v) {
  sb_raw(b, &v, sizeof(v));
}

static void sb_u32(StringInfo b, uint32 v) {
  sb_raw(b, &v, sizeof(v));
}

static void sb_bytes(StringInfo b, const char* s, uint32 n) {
  sb_u32(b, n);
  sb_raw(b, s, n);
}

static void sb_str(StringInfo b, const char* s) {
  sb_bytes(b, s, (uint32)strlen(s));
}

static HTAB* kv_new(const char* name, MemoryContext cx) {
  HASHCTL ctl;
  memset(&ctl, 0, sizeof(ctl));
  ctl.keysize = KeyLen;
  ctl.entrysize = sizeof(Kv);
  ctl.hcxt = cx;
  return hash_create(name, 64, &ctl, HASH_ELEM | HASH_STRINGS | HASH_CONTEXT);
}

static bool kv_put(HTAB* h,
                   MemoryContext cx,
                   const char* key,
                   const char* data,
                   uint32 len) {
  bool found;
  Kv* e = hash_search(h, key, HASH_ENTER, &found);
  if (!found) {
    e->data = NULL;
    e->len = 0;
  }
  e->seen = true;
  if (e->data != NULL && e->len == len && memcmp(e->data, data, len) == 0) {
    return false;
  }
  if (e->data != NULL) {
    pfree(e->data);
  }
  e->data = MemoryContextAlloc(cx, len + 1);
  memcpy(e->data, data, len);
  e->len = len;
  return true;
}

static void kv_sweep(HTAB* h, uint8 type) {
  HASH_SEQ_STATUS s;
  Kv* e;
  StringInfoData b;
  initStringInfo(&b);
  hash_seq_init(&s, h);
  while ((e = hash_seq_search(&s)) != NULL) {
    if (e->seen) {
      e->seen = false;
      continue;
    }
    resetStringInfo(&b);
    sb_str(&b, e->key);
    put_rec(type, &b);
    pfree(e->data);
    hash_search(h, e->key, HASH_REMOVE, NULL);
  }
  pfree(b.data);
}

static HTAB* oid_set_new(void) {
  HASHCTL ctl;
  memset(&ctl, 0, sizeof(ctl));
  ctl.keysize = sizeof(Oid);
  ctl.entrysize = sizeof(Oid);
  ctl.hcxt = StateCxt;
  return hash_create("pgr oids", 64, &ctl,
                     HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
}

static void oid_set_clear(HTAB* h) {
  HASH_SEQ_STATUS s;
  Oid* e;
  hash_seq_init(&s, h);
  while ((e = hash_seq_search(&s)) != NULL) {
    hash_search(h, e, HASH_REMOVE, NULL);
  }
}

void session_mark_dirty(Oid relid) {
  if (Pending != NULL) {
    hash_search(Pending, &relid, HASH_ENTER, NULL);
  }
}

void session_xact_end(bool committed) {
  if (Pending == NULL) {
    return;
  }
  HASH_SEQ_STATUS s;
  Oid* e;
  hash_seq_init(&s, Pending);
  while ((e = hash_seq_search(&s)) != NULL) {
    if (committed) {
      hash_search(Dirty, e, HASH_ENTER, NULL);
    }
    hash_search(Pending, e, HASH_REMOVE, NULL);
  }
}

static bool guc_is_session_state(struct config_generic* guc) {
  if (guc->context == PGC_INTERNAL || guc->context == PGC_POSTMASTER) {
    return false;
  }
  return guc->source >= PGC_S_DATABASE && guc->source != PGC_S_OVERRIDE;
}

static void delta_gucs(void) {
  int num_vars;
  struct config_generic** gucs = get_guc_variables(&num_vars);
  StringInfoData b;
  initStringInfo(&b);
  for (int i = 0; i < num_vars; i++) {
    if (!guc_is_session_state(gucs[i])) {
      continue;
    }
    const char* val = nz(ShowGUCOption(gucs[i], false));
    if (kv_put(Gucs, StateCxt, gucs[i]->name, val, strlen(val) + 1)) {
      resetStringInfo(&b);
      sb_str(&b, gucs[i]->name);
      sb_str(&b, val);
      put_rec(SessGucSet, &b);
    }
  }
  kv_sweep(Gucs, SessGucReset);
  pfree(b.data);
}

static void sb_plansource(StringInfo b,
                          const char* name,
                          bool from_sql,
                          CachedPlanSource* src) {
  const char* q = src->query_string;
  size_t len = strlen(q);
  RawStmt* raw = src->raw_parse_tree;
  if (raw && raw->stmt_location >= 0 && (size_t)raw->stmt_location <= len) {
    q += raw->stmt_location;
    len -= raw->stmt_location;
    if (raw->stmt_len > 0 && (size_t)raw->stmt_len < len) {
      len = raw->stmt_len;
    }
  }
  sb_str(b, name);
  sb_u8(b, from_sql);
  sb_bytes(b, q, (uint32)len);
  sb_u16(b, src->num_params);
  for (int i = 0; i < src->num_params; i++) {
    sb_u32(b, src->param_types[i]);
  }
}

static void each_prepared(PreparedStatement* ps, void* arg) {
  StringInfo b = arg;
  resetStringInfo(b);
  sb_plansource(b, ps->stmt_name, ps->from_sql, ps->plansource);
  if (kv_put(Preps, StateCxt, ps->stmt_name, b->data, b->len)) {
    put_rec(SessPrepPut, b);
  }
}

static void delta_prepared(void) {
  StringInfoData b;
  initStringInfo(&b);
  ForEachPreparedStatement(each_prepared, &b);
  kv_sweep(Preps, SessPrepDrop);
  pfree(b.data);
}

static void flush_chunk(void) {
  if (ChunkBuf.len > 0) {
    put_rec(SessTableChunk, &ChunkBuf);
    resetStringInfo(&ChunkBuf);
  }
}

static void dump_cb(void* data, int len) {
  appendBinaryStringInfo(&ChunkBuf, data, len);
  if (ChunkBuf.len >= ChunkSize) {
    flush_chunk();
  }
}

static void dump_table(Oid relid,
                       const char* tname,
                       const char* cols,
                       const char* post) {
  StringInfoData b;
  initStringInfo(&b);
  sb_str(&b, tname);
  sb_str(&b, cols);
  sb_str(&b, post);
  put_rec(SessTableBegin, &b);
  pfree(b.data);

  initStringInfo(&ChunkBuf);
  Relation rel = table_open(relid, AccessShareLock);
  ParseState* pstate = make_parsestate(NULL);
  List* opts =
      list_make1(makeDefElem("format", (Node*)makeString("binary"), -1));
  CopyToState cs =
      BeginCopyTo(pstate, rel, NULL, relid, NULL, false, dump_cb, NIL, opts);
  DoCopyTo(cs);
  EndCopyTo(cs);
  free_parsestate(pstate);
  table_close(rel, AccessShareLock);
  flush_chunk();
  pfree(ChunkBuf.data);
  put_rec(SessTableEnd, NULL);
}

static void delta_tables(void) {
  if (SPI_connect() != SPI_OK_CONNECT) {
    elog(ERROR, "pgr: SPI_connect failed");
  }
  if (SPI_execute(SQL_ALL, true, 0) != SPI_OK_SELECT) {
    elog(ERROR, "pgr: ttdescribe failed");
  }

  uint64 n = SPI_processed;
  SPITupleTable* tt = SPI_tuptable;
  StringInfoData sig;
  initStringInfo(&sig);

  for (uint64 i = 0; i < n; i++) {
    HeapTuple t = tt->vals[i];
    bool isnull;
    Oid relid = DatumGetObjectId(SPI_getbinval(t, tt->tupdesc, 1, &isnull));
    const char* tname = nz(SPI_getvalue(t, tt->tupdesc, 2));
    const char* cols = nz(SPI_getvalue(t, tt->tupdesc, 3));
    const char* post = nz(SPI_getvalue(t, tt->tupdesc, 4));
    const char* fnode = nz(SPI_getvalue(t, tt->tupdesc, 5));

    resetStringInfo(&sig);
    appendStringInfo(&sig, "%u/%s/%s/%s", relid, fnode, cols, post);
    bool changed = kv_put(Tables, StateCxt, tname, sig.data, sig.len);
    bool dirty = hash_search(Dirty, &relid, HASH_FIND, NULL) != NULL;
    if (changed || dirty) {
      dump_table(relid, tname, cols, post);
    }
  }
  kv_sweep(Tables, SessTableDrop);
  oid_set_clear(Dirty);
  pfree(sig.data);
  SPI_finish();
}

static void start_body(void) {
  delta_gucs();
  delta_prepared();
  delta_tables();
  z_finish();
}

static bool guarded(void (*fn)(void)) {
  bool ok = true;
  MemoryContext oldcxt = CurrentMemoryContext;
  ResourceOwner oldowner = CurrentResourceOwner;

  if (IsTransactionState()) {
    CommandCounterIncrement();
    BeginInternalSubTransaction(NULL);
    PG_TRY();
    {
      PushActiveSnapshot(GetTransactionSnapshot());
      fn();
      PopActiveSnapshot();
      ReleaseCurrentSubTransaction();
    }
    PG_CATCH();
    {
      MemoryContextSwitchTo(oldcxt);
      ErrorData* edata = CopyErrorData();
      FlushErrorState();
      RollbackAndReleaseCurrentSubTransaction();
      ereport(WARNING,
              (errmsg("pgr: session capture failed: %s", edata->message)));
      FreeErrorData(edata);
      ok = false;
    }
    PG_END_TRY();
  } else {
    StartTransactionCommand();
    PG_TRY();
    {
      PushActiveSnapshot(GetTransactionSnapshot());
      fn();
      PopActiveSnapshot();
      CommitTransactionCommand();
    }
    PG_CATCH();
    {
      MemoryContextSwitchTo(oldcxt);
      ErrorData* edata = CopyErrorData();
      FlushErrorState();
      AbortCurrentTransaction();
      ereport(WARNING,
              (errmsg("pgr: session capture failed: %s", edata->message)));
      FreeErrorData(edata);
      ok = false;
    }
    PG_END_TRY();
  }

  MemoryContextSwitchTo(oldcxt);
  CurrentResourceOwner = oldowner;
  return ok;
}

bool session_active(void) {
  return SessionFile != NULL;
}

void session_stop(void) {
  if (SessionFile == NULL) {
    return;
  }
  if (Zctx != NULL) {
    ZSTD_freeCCtx(Zctx);
    Zctx = NULL;
  }
  fclose(SessionFile);
  SessionFile = NULL;
  FrameOpen = false;
  if (StateCxt != NULL) {
    MemoryContextDelete(StateCxt);
    StateCxt = NULL;
  }
  Gucs = NULL;
  Preps = NULL;
  Tables = NULL;
  Dirty = NULL;
  Pending = NULL;
}

static void session_abandon(void) {
  session_stop();
  unlink(SessionPath);
}

static bool session_open(const char* dir, const char* path) {
  char d[MAXPGPATH];
  snprintf(d, sizeof(d), "pgr/sessions/%s", dir);
  MakePGDirectory("pgr");
  MakePGDirectory("pgr/sessions");
  MakePGDirectory(d);

  FILE* f = fopen(path, "wb");
  if (f == NULL) {
    ereport(WARNING, (errmsg("pgr: cannot create %s", path)));
    return false;
  }
  ZSTD_CCtx* z = ZSTD_createCCtx();
  if (z == NULL) {
    fclose(f);
    unlink(path);
    ereport(WARNING, (errmsg("pgr: could not create zstd context")));
    return false;
  }
  ZSTD_CCtx_setParameter(z, ZSTD_c_compressionLevel, 3);

  strlcpy(SessionPath, path, MAXPGPATH);
  SessionFile = f;
  Zctx = z;
  FrameOpen = false;
  StateCxt = AllocSetContextCreate(TopMemoryContext, "pgr session state",
                                   ALLOCSET_DEFAULT_SIZES);
  Gucs = kv_new("pgr gucs", StateCxt);
  Preps = kv_new("pgr preps", StateCxt);
  Tables = kv_new("pgr tables", StateCxt);
  Dirty = oid_set_new();
  Pending = oid_set_new();

  return true;
}

bool session_start(const char* dir, const char* file) {
  char path[MAXPGPATH];
  session_build_path(dir, file, path, sizeof(path));
  if (SessionFile != NULL && strcmp(path, SessionPath) != 0) {
    session_stop();
  }
  if (SessionFile == NULL && !session_open(dir, path)) {
    return false;
  }
  if (!guarded(start_body)) {
    session_abandon();
    return false;
  }
  return true;
}

Datum sql_session_dump(PG_FUNCTION_ARGS) {
  char* dir = text_to_cstring(PG_GETARG_TEXT_PP(0));
  char* file = text_to_cstring(PG_GETARG_TEXT_PP(1));
  if (session_active()) {
    ereport(ERROR, (errmsg("pgr: session capture is active")));
  }
  bool ok = session_start(dir, file);
  session_stop();
  PG_RETURN_INT32(ok ? 1 : 0);
}
