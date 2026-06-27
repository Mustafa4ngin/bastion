#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t ns, cap1, cap2;
  assert(bastion_create_ns(c, &ns) == 0);
  bastion_create_memory(c, NULL, 16, &cap1);
  bastion_create_memory(c, NULL, 16, &cap2);
  assert(bastion_ns_bind(c, ns, 1, cap1) == 0);
  assert(bastion_ns_bind(c, ns, 2, cap2) == 0);
  bastion_cap_t out;
  assert(bastion_ns_lookup(c, ns, 1, &out) == 0);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
