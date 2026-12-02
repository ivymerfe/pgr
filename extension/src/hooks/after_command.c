#include "hooks.h"

#include "tcop/tcopprot.h"

#include "modules/capture.h"

static after_command_hook_type prev = NULL;

static void pgr_after_command_hook(int command) {
  capture_cmd_end();
  if (prev) {
    prev(command);
  }
}

void hook_after_command_install(void) {
  prev = after_command_hook;
  after_command_hook = pgr_after_command_hook;
}
