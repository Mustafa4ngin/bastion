#include <stdint.h>
#include <stddef.h>
#include "bastion/bastion.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  bastion_ctx *c = bastion_ctx_create();
  if (!c) return 0;
  bastion_cap_t s[6];
  int ns = 0;
  for (size_t i = 0; i < size && ns < 5; i++) {
    if (data[i] % 4 == 0) bastion_create_memory(c, NULL, 5 + (data[i] % 32), &s[ns++]);
    if (data[i] % 5 == 1) bastion_ctx_force_growth(c, data[i] % 3);
    if (i % 7 == 0 && ns > 0) bastion_ctx_compact(c);
  }
  bastion_audit(c);
  bastion_ctx_destroy(c);
  return 0;
}
