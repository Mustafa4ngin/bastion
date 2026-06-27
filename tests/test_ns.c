#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t ns;
  bastion_create_ns(c, &ns);
  bastion_cap_t cap;
  bastion_create_memory(c, NULL, 16, &cap);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
