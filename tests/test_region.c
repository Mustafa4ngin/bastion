#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t reg;
  assert(bastion_create_region(c, 256, &reg) == 0);
  uint8_t wbuf[64]; memset(wbuf, 0xAA, 64);
  assert(bastion_region_write(c, reg, 0, wbuf, 64) == 0);
  uint8_t rbuf[64]; memset(rbuf, 0, 64);
  assert(bastion_region_read(c, reg, 0, rbuf, 32) == 0);
  assert(bastion_region_resize(c, reg, 512) == 0);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
