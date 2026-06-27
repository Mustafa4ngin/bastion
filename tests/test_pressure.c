#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t cs[5];
  for(int i=0;i<5;i++) bastion_create_memory(c, NULL, 8, &cs[i]);
  bastion_ctx_force_growth(c, 2);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
