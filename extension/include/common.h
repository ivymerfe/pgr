#pragma once

#include "postgres.h"

#include "port/atomics.h"

enum {
  MsgTypeLsn = 1,
  MsgTypeConnect,
  MsgTypeDisconnect,
  MsgTypeSimpleQuery,
  MsgTypeParse,
  MsgTypeBind,
  MsgTypeExecute,
  MsgTypeClose,
  MsgTypeSync,
};

uint32 reserve_id(const char* subdir, const char* ext);
