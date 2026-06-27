#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t p, mem;
  bastion_create_port(c, 16, &p);
  bastion_create_memory(c, NULL, 64, &mem);
  uint8_t msg[16] = "hello";
  bastion_cap_t caps[1] = {mem};
  bastion_send(c, 0, p, msg, 6, caps, 1, NULL);
  uint8_t buf[32]; size_t dl; bastion_cap_t rc[2]; int n;
  bastion_recv(c, p, buf, sizeof(buf), &dl, rc, 2, &n);
  bastion_ctx_destroy(c);
  return 0;
}
