#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t roots[5];
  for (int r = 0; r < 5; r++) {
    bastion_create_memory(c, NULL, 32 + r*8, &roots[r]);
    bastion_cap_t cur = roots[r];
    for (int d = 0; d < 3; d++) {
      bastion_cap_t ch;
      if (bastion_derive(c, cur, BASTION_RIGHT_ALL, &ch) == 0) cur = ch;
    }
  }
  for (int i = 0; i < 6; i++) {
    bastion_ctx_force_growth(c, 3);
    bastion_ctx_compact(c);
    bastion_audit(c);
  }
  bastion_ctx_destroy(c);
  return 0;
}
