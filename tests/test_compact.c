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
