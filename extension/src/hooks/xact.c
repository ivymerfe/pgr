#include "hooks.h"

#include "access/xact.h"
#include "catalog/namespace.h"
#include "miscadmin.h"
#include "storage/ipc.h"

#include "client_info.h"
#include "shared.h"

bool IsUserTransaction = false;

static bool ExitRegistered = false;
static bool ExitLateRegistered = false;
static bool TempCommitted = false;
static bool ExitDone = false;

static void pgr_exit(int code, Datum arg) {
  if (!Shmem || ExitDone) {
    return;
  }
  ExitDone = true;
  send_timing_event(MsgTypeDisconnect);
  AbortOutOfAnyTransaction();
  capture_exit();
  if (MyReplayId != -1 && session_debug_enabled()) {
    char file[64];
    snprintf(file, sizeof(file), "%d.pgs", MyReplayId);
    session_start("debug_replay", file);
    session_stop();
  }
}

static void ensure_exit_registered(void) {
  if (!is_replay_client() && !capture_running()) {
    return;
  }
  if (!ExitRegistered) {
    before_shmem_exit(pgr_exit, 0);
    ExitRegistered = true;
  }
  if (TempCommitted && !ExitLateRegistered) {
    before_shmem_exit(pgr_exit, 1);
    ExitLateRegistered = true;
  }
}

static void pgr_xact_callback(XactEvent event, void* arg) {
  if (MyBackendType != B_BACKEND || !Shmem) {
    return;
  }
  ensure_exit_registered();
  if ((event == XACT_EVENT_COMMIT || event == XACT_EVENT_PREPARE) &&
      HasTempNamespace()) {
    TempCommitted = true;
  }
  switch (event) {
    case XACT_EVENT_COMMIT:
    case XACT_EVENT_PREPARE:
      session_xact_end(true);
      capture_tx_finish(true);
      break;
    case XACT_EVENT_ABORT:
      session_xact_end(false);
      capture_tx_finish(false);
      break;
    default:
      break;
  }
  if (event == XACT_EVENT_PRE_COMMIT && IsUserTransaction) {
    trace_begin();
  }
  if (event == XACT_EVENT_COMMIT && IsUserTransaction) {
    trace_end('C');
    stats_add_commit();
    IsUserTransaction = false;
  }
  if (event == XACT_EVENT_ABORT && IsUserTransaction) {
    trace_end('A');
    stats_add_abort();
    IsUserTransaction = false;
  }
}

void hook_xact_install(void) {
  RegisterXactCallback(pgr_xact_callback, NULL);
}
