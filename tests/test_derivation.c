#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t root, d1, d2, d3;
  bastion_create_memory(c, NULL, 64, &root);
  bastion_derive(c, root, BASTION_RIGHT_ALL, &d1);
  bastion_derive(c, d1, BASTION_RIGHT_READ | BASTION_RIGHT_DELEGATE, &d2);
  bastion_derive(c, d2, BASTION_RIGHT_READ, &d3);
  bastion_revoke(c, d1);
  bastion_ctx_destroy(c);
  return 0;
}
