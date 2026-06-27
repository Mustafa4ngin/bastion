#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[3];
  for (int i = 0; i < 3; i++) bastion_create_memory(c, NULL, 32, &caps[i]);
  for (int i = 0; i < 2; i++) bastion_ctx_lease(c, &caps[i]);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
