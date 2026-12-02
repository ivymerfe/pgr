#pragma once

#include "common.h"
#include "ring.h"

#include "storage/latch.h"
#include "storage/spin.h"
#include "utils/timestamp.h"

#define SPOOF_NAME_LEN 64
#define SPOOF_REC_LEN 13
#define SPOOF_BLOCK_US (10 * USECS_PER_SEC)
#define SPOOF_MAX_CLIENTS 16384
#define SPOOF_POOL (1 << 21)
#define SPOOF_NIL UINT32_MAX
#define SPOOF_PEND_LIMIT (1024 * 1024)

enum { SpoofTx = 1, SpoofStatement, SpoofClock, SpoofBlockEnd };

typedef struct {
  slock_t lock;
  int worker_pid;
  Latch* latch;
  pg_atomic_uint32 running;
  pg_atomic_uint32 generation;
  bool by_capture;
  char name[SPOOF_NAME_LEN];
  MpscRing ring;
} SpoofWriteShared;

typedef struct {
  uint32 head;
  uint32 tail;
} SpoofQueue;

typedef struct {
  int64 value;
  uint32 next;
  uint32 block;
} SpoofNode;

typedef struct {
  slock_t lock;
  int worker_pid;
  Latch* latch;
  pg_atomic_uint32 active;
  char name[SPOOF_NAME_LEN];
  uint32 free_head;
  uint32 live[3];
  SpoofQueue queues[SPOOF_MAX_CLIENTS][3];
  SpoofNode nodes[SPOOF_POOL];
} SpoofReadShared;

typedef struct {
  SpoofWriteShared w;
  SpoofReadShared r;
} SpoofShared;

void spoof_shared_init(SpoofShared* s);
void spoof_path(const char* name, char* out, size_t n);

bool spoof_recording(void);
bool spoof_writer_name(char* out);
void spoof_record(uint8 kind, TimestampTz value);
void spoof_pending_reset(void);
void spoof_pending_flush(void);
void spoof_capture_begin(void);
void spoof_capture_end(void);
void spoof_writer_ensure(void);

TimestampTz spoof_replay_get(TimestampFuncKind kind, TimestampTz value);
void spoof_reader_ensure(void);
