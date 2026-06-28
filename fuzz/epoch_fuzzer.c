#include <stdint.h>
#include <stddef.h>
#include "bastion/bastion.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  bastion_ctx *c = bastion_ctx_create();
  if (!c) return 0;
  bastion_cap_t caps[4] = {0};
  int n = 0;
  for (size_t i = 0; i < size; i++) {
    uint8_t b = data[i];
    if ((b & 3) == 0 && n < 3) {
      bastion_create_memory(c, NULL, 4 + (b & 31), &caps[n++]);
    } else if ((b & 3) == 1 && n > 0) {
      bastion_derive(c, caps[0], b & 0xf, &caps[(n + 1) % 3]);
    } else if ((b & 3) == 2) {
      bastion_ctx_force_growth(c, 1);
    }
    if (i % 5 == 0) bastion_ctx_compact(c);
  }
  bastion_audit(c);
  bastion_ctx_destroy(c);
  return 0;
}
