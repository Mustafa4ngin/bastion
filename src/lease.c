#include "internal.h"
#include <stdlib.h>
#include <string.h>

int lease_init(struct bastion_ctx *c) {
  if (!c) return -1;
  c->lease_count = 0;
  return 0;
}

int lease_tick(struct bastion_ctx *c) {
  if (!c) return -1;
  int expired = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    struct slot *s = &c->slots[i];
    if (s->gen && s->lease_epoch && s->lease_epoch < c->table_epoch) {
      s->lease_epoch = 0;
      if (s->ref > 0) s->ref--;
      expired++;
    }
  }
  if (c->lease_count > expired) c->lease_count -= expired;
  return expired;
}

int lease_validate(struct bastion_ctx *c, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch && s->lease_epoch < c->table_epoch) return -2;
  return 0;
}

int lease_count_active(struct bastion_ctx *c) { return c ? c->lease_count : 0; }

int lease_force_expire_all(struct bastion_ctx *c) {
  int n=0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].lease_epoch) { c->slots[i].lease_epoch = 1; n++; }
  }
  c->lease_count = 0;
  return n;
}

int lease_rederive(struct bastion_ctx *c, bastion_cap_t base, bastion_cap_t *out) {
  if (lease_validate(c, base) != 0) return -1;
  return bastion_derive(c, base, BASTION_RIGHT_ALL, out);
}

int lease_full_pressure(struct bastion_ctx *c) {
  if (!c) return 0;
  int expired = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) {
      c->slots[i].lease_epoch = 0;
      if (c->slots[i].ref > 0) c->slots[i].ref--;
      expired++;
    }
  }
  if (c->lease_count > expired) c->lease_count -= expired;
  return expired;
}

int lease_renew_on_carried_use(struct bastion_ctx *c, bastion_cap_t cap, uint32_t extra) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch) {
    s->lease_epoch = c->table_epoch + extra;
    return 1;
  }
  return 0;
}

int lease_pressure_sweep_full(struct bastion_ctx *c) {
  if (!c) return 0;
  int exp = lease_full_pressure(c);
  return exp;
}

int lease_renew_all_active(struct bastion_ctx *c, uint32_t delta) {
  if (!c) return 0;
  int n=0;
  for (uint32_t i=0;i<c->nslots;i++) if (c->slots[i].gen && c->slots[i].lease_epoch) {
    c->slots[i].lease_epoch = c->table_epoch + delta; n++;
  }
  return n;
}

int bastion_lease_drop(bastion_ctx *ctx, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, cap, &s, &i)) return -1;
  if (s->lease_epoch) {
    s->lease_epoch = 0;
    if (ctx->lease_count > 0) ctx->lease_count--;
    return 0;
  }
  return -1;
}
