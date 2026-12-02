#include "hooks.h"

#include "libpq/auth.h"

#include "client_info.h"
#include "modules/timing.h"

static ClientAuthentication_hook_type prev = NULL;

static void pgr_ClientAuthentication_hook(struct Port* port, int status) {
  read_client_info(port);
  send_timing_event(MsgTypeConnect);
  if (prev) {
    prev(port, status);
  }
}

void hook_auth_install(void) {
  prev = ClientAuthentication_hook;
  ClientAuthentication_hook = pgr_ClientAuthentication_hook;
}
