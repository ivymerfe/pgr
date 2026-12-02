#pragma once

#include "postgres.h"

extern bool IsUserTransaction;

void setup_hooks(void);

void hook_shmem_install(void);
void hook_simple_query_install(void);
void hook_parse_install(void);
void hook_bind_install(void);
void hook_execute_install(void);
void hook_close_install(void);
void hook_sync_install(void);
void hook_after_command_install(void);
void hook_emit_log_install(void);
void hook_auth_install(void);
void hook_post_parse_install(void);
void hook_planner_install(void);
void hook_executor_install(void);
void hook_utility_install(void);
void hook_xact_install(void);
void hook_timestamp_install(void);
