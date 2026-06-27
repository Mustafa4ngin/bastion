#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t c1; bastion_create_memory(c, NULL, 16, &c1);
  bastion_ctx_force_growth(c, 2);
  bastion_ctx_compact(c);
  bastion_ctx_compact_force(c);
  bastion_ctx_destroy(c);

  for(int i=0; i<4; i++){
    bastion_cap_t t;
    if(bastion_create_memory(c, NULL, 8+i, &t)==0){
      bastion_derive(c, caps[0] ? caps[0] : t , 0x7, &t);
      bastion_ctx_force_growth(c, 1);
      bastion_ctx_compact(c);
      bastion_audit(c);
    }
  }
  return 0;
}
