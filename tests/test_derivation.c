#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t root; bastion_create_memory(c, NULL, 32, &root);
  bastion_cap_t d1; bastion_derive(c, root, BASTION_RIGHT_ALL, &d1);
  bastion_revoke(c, d1);
  bastion_ctx_destroy(c);
  return 0;
}
