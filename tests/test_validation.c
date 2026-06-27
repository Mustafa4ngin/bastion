#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t cs[4];
  for (int i = 0; i < 4; i++) bastion_create_memory(c, NULL, 16, &cs[i]);
  bastion_derive(c, cs[0], BASTION_RIGHT_ALL, &cs[2]);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_audit(c);
  bastion_ctx_destroy(c);
  return 0;
}
