#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t c1; bastion_create_memory(c, NULL, 16, &c1);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_audit(c);
  bastion_ctx_destroy(c);
  return 0;
}
