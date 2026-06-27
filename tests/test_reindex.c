#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t cs[6];
  for (int j = 0; j < 6; j++) {
    bastion_create_memory(c, NULL, 8 + j, &cs[j]);
    if (j % 2) bastion_derive(c, cs[0], 0x3, &cs[j]);
  }
  bastion_ctx_force_growth(c, 3);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
