#pragma once

#include "common.h"

typedef struct {
  pg_atomic_uint32 debug_enabled;
} SessionShared;

enum {
  SessGucSet = 1,
  SessGucReset,
  SessPrepPut,
  SessPrepDrop,
  SessTableBegin,
  SessTableChunk,
  SessTableEnd,
  SessTableDrop,
};

void session_shared_init(SessionShared* s);
bool session_debug_enabled(void);
void session_build_path(const char* dir,
                        const char* file,
                        char* out,
                        size_t n);

bool session_start(const char* dir, const char* file);
void session_stop(void);
bool session_active(void);
void session_mark_dirty(Oid relid);
void session_xact_end(bool committed);

int session_restore(const char* dir, const char* file);
