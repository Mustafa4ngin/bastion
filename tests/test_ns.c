#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t ns, cap;
  bastion_create_ns(c, &ns);
  bastion_create_memory(c, NULL, 16, &cap);
  bastion_ns_bind(c, ns, 42, cap);
  bastion_cap_t out=0;
  bastion_ns_lookup(c, ns, 42, &out);
  bastion_ctx_destroy(c);
  return 0;
}
