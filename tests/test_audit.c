#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[10];
  for (int i = 0; i < 10; i++) {
    bastion_create_memory(c, NULL, 8 + i, &caps[i]);
    if (i % 3 == 0) bastion_derive(c, caps[0], 0xf, &caps[i]);
  }
  bastion_audit(c);
  for (int i = 0; i < 3; i++) {
    bastion_ctx_force_growth(c, 1);
    bastion_ctx_compact(c);
    bastion_audit(c);
  }
  bastion_ctx_destroy(c);
  return 0;
}
