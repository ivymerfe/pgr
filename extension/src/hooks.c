#include "hooks.h"

void setup_hooks(void) {
  hook_shmem_install();
  hook_simple_query_install();
  hook_parse_install();
  hook_bind_install();
  hook_execute_install();
  hook_close_install();
  hook_sync_install();
  hook_after_command_install();
  hook_emit_log_install();
  hook_auth_install();
  hook_post_parse_install();
  hook_planner_install();
  hook_executor_install();
  hook_utility_install();
  hook_xact_install();
  hook_timestamp_install();
}
