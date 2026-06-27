#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t roots[4];
  for(int r=0; r<4; r++) bastion_create_memory(c, NULL, 64, &roots[r]);
  for(int i=0; i<6; i++) {
    bastion_ctx_force_growth(c, 3);
    bastion_ctx_compact(c);
    bastion_audit(c);
  }
  bastion_cap_t p; bastion_create_port(c, 16, &p);
  uint8_t d[8]={0}; bastion_send(c, 0, p, d, 4, roots, 2, NULL);
  bastion_ctx_destroy(c);
  return 0;
}
