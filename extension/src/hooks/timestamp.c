#include "hooks.h"

#include "miscadmin.h"
#include "utils/timestamp.h"

#include "client_info.h"
#include "modules/spoof.h"
#include "shared.h"

static timestamp_func_hook_type prev = NULL;

static TimestampTz pgr_timestamp_func_hook(TimestampFuncKind kind,
                                           TimestampTz value) {
  if (prev) {
    value = prev(kind, value);
  }
  if (MyBackendType != B_BACKEND || !Shmem) {
    return value;
  }
  if (is_replay_client()) {
    return spoof_replay_get(kind, value);
  }
  spoof_record(kind, value);
  return value;
}

void hook_timestamp_install(void) {
  prev = timestamp_func_hook;
  timestamp_func_hook = pgr_timestamp_func_hook;
}
