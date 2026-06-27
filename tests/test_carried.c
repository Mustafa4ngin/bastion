#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t p, m1, m2;
  bastion_create_port(c, 4, &p);
  bastion_create_memory(c, NULL, 16, &m1);
  bastion_create_memory(c, NULL, 16, &m2);
  uint8_t data[4] = {0xAA};
  bastion_cap_t sc[2] = {m1, m2};
  bastion_send(c, 0, p, data, 4, sc, 2, NULL);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
