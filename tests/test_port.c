#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t p, m1, m2;
  bastion_create_port(c, 8, &p);
  bastion_create_memory(c, NULL, 32, &m1);
  bastion_create_memory(c, NULL, 32, &m2);
  uint8_t data[8] = {1,2,3};
  bastion_cap_t sc[2]={m1,m2};
  bastion_send(c, 0, p, data, 3, sc, 2, NULL);
  uint8_t r[16]; size_t dl; bastion_cap_t rc[2]; int n;
  bastion_recv(c, p, r, sizeof(r), &dl, rc, 2, &n);
  bastion_ctx_destroy(c);

  for (int extra=0; extra<3; extra++) {
    bastion_cap_t t;
    if (bastion_create_memory(c, NULL, 8+extra, &t)==0) {
      bastion_derive(c, caps[0] ? caps[0] : t, 0x3, &t);
      bastion_ctx_force_growth(c, 1);
      bastion_ctx_compact(c);
      bastion_audit(c);
    }
  }
  return 0;
}
