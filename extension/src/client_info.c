#include "client_info.h"

int32 MyReplayId = -1;
bool ClientIsPsql = false;
uint64 StatementIndex = 0;

void read_client_info(Port* port) {
  ListCell* lc;
  for (lc = list_head(port->guc_options); lc != NULL;
       lc = lnext(port->guc_options, lc)) {
    char* name = (char*)lfirst(lc);
    ListCell* lc2 = lnext(port->guc_options, lc);
    char* value;

    if (lc2 == NULL) {
      break;
    }

    value = (char*)lfirst(lc2);

    if (strcmp(name, "application_name") == 0) {
      if (strcmp(value, "psql") == 0) {
        ClientIsPsql = true;
      }
    }

    if (strcmp(name, "pgr.client_id") == 0) {
      char* endptr;
      long parsed;

      errno = 0;
      parsed = strtol(value, &endptr, 10);
      if (errno == 0 && endptr != value && *endptr == '\0' &&
          parsed >= INT32_MIN && parsed <= INT32_MAX) {
        MyReplayId = (int32)parsed;
        return;
      }
    }
    lc = lc2;
  }
}

bool is_replay_client(void) {
  return MyReplayId != -1;
}
