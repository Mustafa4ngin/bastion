#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[8];
  for (int i = 0; i < 8; i++) bastion_create_memory(c, NULL, 8, &caps[i]);
  for (int i = 0; i < 3; i++) {
    bastion_ctx_force_growth(c, 2);
    bastion_ctx_compact(c);
    bastion_ctx_compact_force(c);
  }
  bastion_ctx_destroy(c);
  return 0;
}
