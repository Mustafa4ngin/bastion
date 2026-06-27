#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t reg; bastion_create_region(c, 128, &reg);
  uint8_t w[16]; memset(w, 0xAA, 16);
  bastion_region_write(c, reg, 0, w, 16);
  uint8_t r[16]; bastion_region_read(c, reg, 0, r, 16);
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
