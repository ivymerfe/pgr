#pragma once

#include "common.h"

#include "libpq/libpq-be.h"

extern int32 MyReplayId;
extern bool ClientIsPsql;
extern uint64 StatementIndex;

void read_client_info(Port* port);
bool is_replay_client(void);
