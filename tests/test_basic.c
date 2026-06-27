#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t cap;
  bastion_create_memory(c, NULL, 128, &cap);
  bastion_cap_t d; bastion_derive(c, cap, BASTION_RIGHT_ALL, &d);
  bastion_revoke(c, cap);
  bastion_ctx_destroy(c);
  return 0;
}
