#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t root;
  bastion_create_memory(c, NULL, 64, &root);
  bastion_cap_t d1, d2;
  bastion_derive(c, root, BASTION_RIGHT_ALL, &d1);
  bastion_derive(c, d1, BASTION_RIGHT_READ, &d2);
  bastion_ctx_lease(c, &d1);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
