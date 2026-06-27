#include "internal.h"
#include <string.h>

int ctx_enforce_leases(struct bastion_ctx *c) {
  if (!c) return 0;
  int expired = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) {
      c->slots[i].lease_epoch = 0;
      if (c->slots[i].ref > 0) c->slots[i].ref--;
      expired++;
    }
  }
  if (c->lease_count > expired) c->lease_count -= expired;
  return expired;
}

int ctx_lease_create(struct bastion_ctx *c, bastion_cap_t *o) {
  if (!c || !o) return -1;
  c->lease_count++;
  return bastion_create_memory(c, NULL, 8, o);
}

int ctx_lease_drop(struct bastion_ctx *c, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch) {
    s->lease_epoch = 0;
    if (c->lease_count) c->lease_count--;
    return 0;
  }
  return -1;
}

int bastion_lease_drop(bastion_ctx *ctx, bastion_cap_t cap) {
  return ctx_lease_drop(ctx, cap);
}
