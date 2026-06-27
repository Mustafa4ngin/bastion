#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t cap;
  assert(bastion_create_memory(c, NULL, 128, &cap) == 0);
  bastion_cap_t d;
  assert(bastion_derive(c, cap, BASTION_RIGHT_ALL, &d) == 0);
  assert(bastion_revoke(c, cap) == 0);
  bastion_ctx_destroy(c);
  return 0;
}
