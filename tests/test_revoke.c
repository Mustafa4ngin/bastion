#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t root; bastion_create_memory(c, NULL, 64, &root);
  bastion_cap_t d; bastion_derive(c, root, BASTION_RIGHT_ALL, &d);
  bastion_revoke(c, root);
  bastion_ctx_destroy(c);
  return 0;
}
