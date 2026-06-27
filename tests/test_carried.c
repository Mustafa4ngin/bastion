#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t p, m;
  bastion_create_port(c, 4, &p);
  bastion_create_memory(c, NULL, 16, &m);
  uint8_t d[4]={0};
  bastion_cap_t sc[1]={m};
  bastion_send(c, 0, p, d, 4, sc, 1, NULL);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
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
