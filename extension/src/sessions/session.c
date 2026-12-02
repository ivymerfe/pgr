#include "modules/session.h"

#include "fmgr.h"

#include "shared.h"

PG_FUNCTION_INFO_V1(sql_session_debug);

void session_shared_init(SessionShared* s) {
  pg_atomic_init_u32(&s->debug_enabled, 0);
}

bool session_debug_enabled(void) {
  return pg_atomic_read_u32(&Shmem->session.debug_enabled) != 0;
}

static bool valid_part(const char* s) {
  return s[0] != '\0' && strcmp(s, ".") != 0 && strcmp(s, "..") != 0 &&
         strchr(s, '/') == NULL;
}

void session_build_path(const char* dir,
                        const char* file,
                        char* out,
                        size_t n) {
  if (!valid_part(dir) || !valid_part(file)) {
    ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                    errmsg("pgr: invalid session directory or file name")));
  }
  if (snprintf(out, n, "pgr/sessions/%s/%s", dir, file) >= (int)n) {
    ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                    errmsg("pgr: session path too long")));
  }
}

Datum sql_session_debug(PG_FUNCTION_ARGS) {
  pg_atomic_write_u32(&Shmem->session.debug_enabled, PG_GETARG_BOOL(0));
  PG_RETURN_VOID();
}
