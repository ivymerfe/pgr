#pragma once

#include "common.h"
#include "ring.h"

#include "nodes/params.h"
#include "storage/latch.h"
#include "storage/spin.h"

typedef struct {
  pg_atomic_uint32 id;
  pg_atomic_uint32 running;
  pg_atomic_uint32 generation;
  slock_t lock;
  int worker_pid;
  Latch* latch;
  pg_atomic_uint32 next_client_id;
  pg_atomic_uint32 wal_ready;
  slock_t xlock;
  uint32 open_xacts;
  uint32 pending_xacts;
  MpscRing ring;
} CaptureShared;

extern bool CaptureLive;
extern uint32 MyCaptureGen;
extern uint32 MyClientId;

void capture_shared_init(CaptureShared* c);
bool capture_running(void);
uint32 capture_generation(void);
uint32 capture_id(void);
void capture_wakeup(void);
void capture_worker_ensure(void);

bool capture_gate(void);
void capture_tx_finish(bool committed);
void capture_cmd_end(void);
void capture_exit(void);

void capture_simple_query(const char* query);
void capture_parse(const char* stmt_name, const char* query, Oid* types, int n);
void capture_bind(const char* portal,
                  const char* stmt,
                  int nrf,
                  int16* rf,
                  int np,
                  ParamListInfo params);
void capture_execute(const char* portal, long max_rows);
void capture_close(int close_type, const char* target);
void capture_sync(void);

enum { CapSinkNone, CapSinkLive, CapSinkBuffered };

int capture_ts_sink(void);
