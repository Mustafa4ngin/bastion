#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t roots[4];
  for (int i = 0; i < 4; i++) bastion_create_memory(c, NULL, 16, &roots[i]);
  bastion_cap_t children[8];
  for (int i = 0; i < 4; i++) {
    bastion_derive(c, roots[i % 2], BASTION_RIGHT_ALL, &children[i]);
  }
  for (int i = 0; i < 3; i++) bastion_revoke(c, roots[i]);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
