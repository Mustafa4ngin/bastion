#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[6];
  for (int i = 0; i < 6; i++) bastion_create_memory(c, NULL, 16, &caps[i]);
  for (int i = 0; i < 3; i++) {
    bastion_derive(c, caps[i], BASTION_RIGHT_ALL, &caps[i+3]);
  }
  bastion_ctx_force_growth(c, 2);
  bastion_ctx_compact(c);
  bastion_audit(c);
  bastion_ctx_destroy(c);
  return 0;
}
