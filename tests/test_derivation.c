#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t root, d1, d2;
  bastion_create_memory(c, NULL, 64, &root);
  bastion_derive(c, root, BASTION_RIGHT_ALL, &d1);
  bastion_derive(c, d1, BASTION_RIGHT_READ, &d2);
  bastion_revoke(c, d1);
  bastion_ctx_destroy(c);

  for (int extra=0; extra<3; extra++) {
    bastion_cap_t t;
    if (bastion_create_memory(c, NULL, 8+extra, &t)==0) {
      bastion_derive(c, caps[0] ? caps[0] : t, 0x3, &t);
      bastion_ctx_force_growth(c, 1);
      bastion_ctx_compact(c);
      bastion_audit(c);
    }
  }
  return 0;
}
