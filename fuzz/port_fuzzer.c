#include <stdint.h>
#include <stddef.h>
#include "bastion/bastion.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  bastion_ctx *c = bastion_ctx_create();
  if (!c) return 0;
  bastion_cap_t p, m;
  bastion_create_port(c, 8, &p);
  bastion_create_memory(c, NULL, 8, &m);
  for (size_t i = 0; i < size; i++) {
    if (data[i] % 3 == 0) {
      bastion_cap_t cs[1] = {m};
      bastion_send(c, 0, p, data + i, 1 + (data[i] % 5), cs, 1, NULL);
    }
    if (data[i] % 4 == 1) {
      uint8_t db[16]; size_t dl; bastion_cap_t rc[1]; int rn;
      bastion_recv(c, p, db, sizeof(db), &dl, rc, 1, &rn);
    }
  }
  bastion_ctx_destroy(c);
  return 0;
}
