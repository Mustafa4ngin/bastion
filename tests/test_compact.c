#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[6];
  for(int i=0;i<6;i++) bastion_create_memory(c, NULL, 16, &caps[i]);
  bastion_ctx_force_growth(c, 4);
  bastion_ctx_compact(c);
  bastion_ctx_compact_force(c);
  bastion_ctx_destroy(c);
  return 0;
}
