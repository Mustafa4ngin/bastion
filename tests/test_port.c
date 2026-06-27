#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t p, mem;
  assert(bastion_create_port(c, 16, &p) == 0);
  assert(bastion_create_memory(c, NULL, 64, &mem) == 0);
  uint8_t msg[16] = "hello cap";
  bastion_cap_t caps[1] = {mem};
  assert(bastion_send(c, 0, p, msg, sizeof(msg), caps, 1, NULL) == 0);
  uint8_t dbuf[32]; size_t dl; bastion_cap_t rcaps[2]; int nout;
  assert(bastion_recv(c, p, dbuf, sizeof(dbuf), &dl, rcaps, 2, &nout) == 0);
  bastion_ctx_destroy(c);
  return 0;
}
