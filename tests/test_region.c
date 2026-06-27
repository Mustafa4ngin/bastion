#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t reg; bastion_create_region(c, 256, &reg);
  uint8_t w[32]; memset(w, 0xAB, 32);
  bastion_region_write(c, reg, 0, w, 32);
  uint8_t r[32]; bastion_region_read(c, reg, 0, r, 32);
  bastion_ctx_destroy(c);
  return 0;
}
