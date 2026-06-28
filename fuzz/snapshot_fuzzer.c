#include <stdint.h>
#include <stddef.h>
#include "bastion/bastion.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  bastion_ctx *c = bastion_ctx_create();
  if (!c) return 0;
  bastion_cap_t cap;
  bastion_create_memory(c, NULL, 4 + (size % 32), &cap);
  for (size_t i = 0; i < size && i < 10; i++) if (data[i] % 2) bastion_derive(c, cap, 0x3, &cap);
  bastion_ctx_force_growth(c, 1);
  bastion_ctx_compact(c);
  bastion_audit(c);
  bastion_ctx_destroy(c);
  return 0;
}
