#include "hooks.h"

#include "modules/capture.h"

static emit_log_hook_type prev = NULL;

static void pgr_emit_log_hook(ErrorData* edata) {
  if (edata->elevel >= ERROR) {
    capture_cmd_end();
  }
  if (prev) {
    prev(edata);
  }
}

void hook_emit_log_install(void) {
  prev = emit_log_hook;
  emit_log_hook = pgr_emit_log_hook;
}
