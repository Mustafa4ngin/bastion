#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t roots[3];
  for(int r=0; r<3; r++) bastion_create_memory(c, NULL, 32, &roots[r]);
  for(int i=0; i<4; i++) {
    bastion_ctx_force_growth(c, 2);
    bastion_ctx_compact(c);
    bastion_audit(c);
  }
  bastion_cap_t p; bastion_create_port(c, 8, &p);
  uint8_t d[4]={0}; bastion_send(c, 0, p, d, 2, roots, 1, NULL);
  bastion_ctx_destroy(c);
  return 0;
}
