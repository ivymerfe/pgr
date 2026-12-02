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
#include "parser/analyze.h"
#include "parser/parse_node.h"
#include "parser/parse_relation.h"
#include "storage/fd.h"
#include "tcop/tcopprot.h"
#include "tcop/utility.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/hsearch.h"
#include "utils/plancache.h"
#include "utils/snapmgr.h"

#include <zstd.h>

#define KeyLen 128

PG_FUNCTION_INFO_V1(sql_session_restore);

typedef struct {
  char key[KeyLen];
  char* data;
  uint32 len;
  bool seen;
} Kv;

typedef struct {
  const char* p;
} Cur;

static FILE* ReadFile = NULL;
static ZSTD_DCtx* Dctx = NULL;
static char ZIn[128 * 1024];
static ZSTD_inBuffer In = {ZIn, 0, 0};
static uint32 ChunkLeft = 0;
static bool ChunkDone = false;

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

static uint8 c_u8(Cur* c) {
  uint8 v = *(const uint8*)c->p;
  c->p += 1;
  return v;
}

static uint16 c_u16(Cur* c) {
  uint16 v;
  memcpy(&v, c->p, sizeof(v));
  c->p += sizeof(v);
  return v;
}

static uint32 c_u32(Cur* c) {
  uint32 v;
  memcpy(&v, c->p, sizeof(v));
  c->p += sizeof(v);
  return v;
}

static char* c_str(Cur* c) {
  uint32 n = c_u32(c);
  char* s = pnstrdup(c->p, n);
  c->p += n;
  return s;
}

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

static void rd(void* p, size_t n) {
  if (z_read(p, n) != n) {
    ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED),
                    errmsg("pgr: session file is truncated")));
  }
}

static bool rd_hdr(uint8* type, uint32* len) {
  if (z_read(type, 1) != 1) {
    return false;
  }
  rd(len, sizeof(*len));
  return true;
}

static int load_cb(void* buf, int minread, int maxread) {
  while (ChunkLeft == 0) {
    if (ChunkDone) {
      return 0;
    }
    uint8 type;
    uint32 len;
    if (!rd_hdr(&type, &len)) {
      ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED),
                      errmsg("pgr: session file is truncated")));
    }
    if (type == SessTableEnd) {
      ChunkDone = true;
      return 0;
    }
    if (type != SessTableChunk) {
      ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED),
                      errmsg("pgr: unexpected record in table data")));
    }
    ChunkLeft = len;
  }
  size_t want = (size_t)maxread;
  if (want > ChunkLeft) {
    want = ChunkLeft;
  }
  rd(buf, want);
  ChunkLeft -= (uint32)want;
  return (int)want;
}

static void drain_chunks(void) {
  char tmp[8192];
  while (load_cb(tmp, 1, sizeof(tmp)) > 0) {
  }
}

static void exec_sql(const char* sql) {
  if (SPI_execute(sql, false, 0) < 0) {
    elog(ERROR, "pgr: restore failed: %s", sql);
  }
}

static void drop_table(const char* tname) {
  StringInfoData sql;
  initStringInfo(&sql);
  appendStringInfo(&sql, "DROP TABLE IF EXISTS pg_temp.%s",
                   quote_identifier(tname));
  exec_sql(sql.data);
  pfree(sql.data);
}

static void restore_table(Cur* c) {
  char* tname = c_str(c);
  char* cols = c_str(c);
  char* post = c_str(c);
  ChunkLeft = 0;
  ChunkDone = false;

  drop_table(tname);
  StringInfoData sql;
  initStringInfo(&sql);
  appendStringInfo(&sql, "CREATE TEMP TABLE %s (%s)", quote_identifier(tname),
                   cols);
  exec_sql(sql.data);
  pfree(sql.data);

  Relation rel =
      table_openrv(makeRangeVar("pg_temp", tname, -1), RowExclusiveLock);
  ParseState* pstate = make_parsestate(NULL);
  ParseNamespaceItem* nsitem = addRangeTableEntryForRelation(
      pstate, rel, RowExclusiveLock, NULL, false, false);
  nsitem->p_perminfo->requiredPerms = ACL_INSERT;
  List* opts =
      list_make1(makeDefElem("format", (Node*)makeString("binary"), -1));
  CopyFromState cs =
      BeginCopyFrom(pstate, rel, NULL, NULL, false, load_cb, NIL, opts);
  CopyFrom(cs);
  EndCopyFrom(cs);
  drain_chunks();
  free_parsestate(pstate);
  table_close(rel, RowExclusiveLock);

  if (post[0]) {
    exec_sql(post);
  }
}

static void restore_protocol_prepared(const char* name,
                                      const char* q,
                                      int np,
                                      const Oid* types) {
  List* trees = pg_parse_query(q);
  if (list_length(trees) > 1) {
    ereport(ERROR, (errmsg("pgr: cannot restore prepared statement \"%s\": %s",
                           name, q)));
  }

  Oid* pt = palloc((np + 1) * sizeof(Oid));
  memcpy(pt, types, np * sizeof(Oid));
  int n = np;
  List* qtrees = NIL;
  bool lazy = false;
  CachedPlanSource* psrc;

  if (trees == NIL) {
    psrc = CreateCachedPlan(NULL, q, CMDTAG_UNKNOWN);
  } else {
    RawStmt* raw = linitial_node(RawStmt, trees);
    psrc = CreateCachedPlan(raw, q, CreateCommandTag(raw->stmt));
    lazy = analyze_requires_snapshot(raw);
    if (!lazy) {
      qtrees = pg_analyze_and_rewrite_varparams(raw, q, &pt, &n, NULL);
    }
  }
  CompleteCachedPlan(psrc, qtrees, NULL, pt, n, NULL, NULL,
                     CURSOR_OPT_PARALLEL_OK, !lazy);
  if (lazy) {
    psrc->is_valid = false;
  }
  StorePreparedStatement(name, psrc, false);
}

static void apply_one_prepared(const char* name,
                               bool from_sql,
                               const char* q,
                               int np,
                               const Oid* types) {
  MemoryContext oldcxt = CurrentMemoryContext;
  ResourceOwner oldowner = CurrentResourceOwner;

  BeginInternalSubTransaction(NULL);
  PG_TRY();
  {
    if (from_sql) {
      exec_sql(q);
    } else {
      restore_protocol_prepared(name, q, np, types);
    }
    ReleaseCurrentSubTransaction();
  }
  PG_CATCH();
  {
    MemoryContextSwitchTo(oldcxt);
    ErrorData* edata = CopyErrorData();
    FlushErrorState();
    RollbackAndReleaseCurrentSubTransaction();
    ereport(WARNING, (errmsg("pgr: cannot restore prepared \"%s\": %s", name,
                             edata->message)));
    FreeErrorData(edata);
  }
  PG_END_TRY();

  MemoryContextSwitchTo(oldcxt);
  CurrentResourceOwner = oldowner;
}

static void apply_prepared(const char* buf) {
  Cur c = {buf};
  char* name = c_str(&c);
  bool from_sql = c_u8(&c);
  char* q = c_str(&c);
  uint16 np = c_u16(&c);
  Oid* types = palloc((np + 1) * sizeof(Oid));
  for (int j = 0; j < np; j++) {
    types[j] = c_u32(&c);
  }
  apply_one_prepared(name, from_sql, q, np, types);
}

static bool restore_guarded(void (*fn)(void)) {
  bool ok = true;
  MemoryContext oldcxt = CurrentMemoryContext;
  ResourceOwner oldowner = CurrentResourceOwner;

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
            (errmsg("pgr: session restore failed: %s", edata->message)));
    FreeErrorData(edata);
    ok = false;
  }
  PG_END_TRY();

  MemoryContextSwitchTo(oldcxt);
  CurrentResourceOwner = oldowner;
  return ok;
}

static void restore_body(void) {
  if (SPI_connect() != SPI_OK_CONNECT) {
    elog(ERROR, "pgr: SPI_connect failed");
  }

  MemoryContext cx = CurrentMemoryContext;
  HTAB* rgucs = kv_new("pgr restore gucs", cx);
  HTAB* rpreps = kv_new("pgr restore preps", cx);

  for (;;) {
    uint8 type;
    uint32 len;
    if (!rd_hdr(&type, &len)) {
      break;
    }
    char* buf = palloc(len + 1);
    rd(buf, len);
    Cur c = {buf};

    switch (type) {
      case SessGucSet: {
        char* name = c_str(&c);
        char* val = c_str(&c);
        kv_put(rgucs, cx, name, val, strlen(val) + 1);
        break;
      }
      case SessGucReset:
        hash_search(rgucs, c_str(&c), HASH_REMOVE, NULL);
        break;
      case SessPrepPut: {
        Cur k = {buf};
        kv_put(rpreps, cx, c_str(&k), buf, len);
        break;
      }
      case SessPrepDrop:
        hash_search(rpreps, c_str(&c), HASH_REMOVE, NULL);
        break;
      case SessTableBegin:
        restore_table(&c);
        break;
      case SessTableDrop:
        drop_table(c_str(&c));
        break;
      default:
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED),
                        errmsg("pgr: unknown session record %d", type)));
    }
    pfree(buf);
  }

  HASH_SEQ_STATUS s;
  Kv* e;
  hash_seq_init(&s, rgucs);
  while ((e = hash_seq_search(&s)) != NULL) {
    set_config_option(e->key, e->data, superuser() ? PGC_SUSET : PGC_USERSET,
                      PGC_S_SESSION, GUC_ACTION_SET, true, WARNING, false);
  }
  hash_seq_init(&s, rpreps);
  while ((e = hash_seq_search(&s)) != NULL) {
    apply_prepared(e->data);
  }

  SPI_finish();
}

int session_restore(const char* dir, const char* file) {
  char path[MAXPGPATH];

  session_build_path(dir, file, path, sizeof(path));
  ReadFile = AllocateFile(path, PG_BINARY_R);
  if (!ReadFile) {
    ereport(ERROR, (errcode_for_file_access(),
                    errmsg("pgr: cannot open \"%s\": %m", path)));
  }
  Dctx = ZSTD_createDCtx();
  if (Dctx == NULL) {
    FreeFile(ReadFile);
    ReadFile = NULL;
    ereport(ERROR, (errmsg("pgr: could not create zstd context")));
  }
  In.pos = 0;
  In.size = 0;
  bool ok = restore_guarded(restore_body);

  ZSTD_freeDCtx(Dctx);
  Dctx = NULL;
  FreeFile(ReadFile);
  ReadFile = NULL;
  return ok ? 1 : 0;
}

Datum sql_session_restore(PG_FUNCTION_ARGS) {
  char* dir = text_to_cstring(PG_GETARG_TEXT_PP(0));
  char* file = text_to_cstring(PG_GETARG_TEXT_PP(1));
  PG_RETURN_INT32(session_restore(dir, file));
}
