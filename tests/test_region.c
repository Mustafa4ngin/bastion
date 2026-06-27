#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"

int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[5];
  for(int i = 0; i < 5; i++) {
    bastion_create_memory(c, NULL, 128 + i, &caps[i]);
  }
  bastion_cap_t d;
  bastion_derive(c, caps[0], 0xf, &d);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_audit(c);
  bastion_cap_t p;
  bastion_create_port(c, 8, &p);
  uint8_t data[8] = {0};
  bastion_send(c, 0, p, data, 4, caps, 2, NULL);
  uint8_t rbuf[16]; size_t dl; bastion_cap_t rc[2]; int n;
  bastion_recv(c, p, rbuf, sizeof(rbuf), &dl, rc, 2, &n);
  bastion_ctx_destroy(c);
  return 0;
}
