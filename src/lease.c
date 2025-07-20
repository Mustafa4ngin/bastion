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

int lease_init(struct bastion_ctx *c) {
  if (!c) return -1;
  c->lease_count = 0;
  return 0;
}

int lease_tick(struct bastion_ctx *c) {
  if (!c) return 0;
  return ctx_enforce_leases(c);
}

int lease_full_pressure(struct bastion_ctx *c) {
  if (!c) return 0;
  int e1 = ctx_enforce_leases(c);
  int e2 = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch && c->slots[i].parent) {
      /* cascade check on derived */
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg,&ps,&pr);
      struct slot *psl; uint32_t pi;
      if (table_get_slot(c, c->slots[i].parent, &psl, &pi) && psl->lease_epoch == 0) {
        c->slots[i].lease_epoch = 0;
        e2++;
      }
    }
  }
  return e1 + e2;
}

int lease_validate(struct bastion_ctx *c, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch && s->lease_epoch < c->table_epoch) return -1;
  return 0;
}

int lease_force_expire_all(struct bastion_ctx *c) {
  if (!c) return 0;
  int n=0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch) {
      c->slots[i].lease_epoch = 0;
      n++;
    }
  }
  c->lease_count = 0;
  return n;
}

int lease_rederive(struct bastion_ctx *c, bastion_cap_t base, bastion_cap_t *out) {
  if (!c || !out) return -1;
  struct slot *s; uint32_t i;
  if (table_get_slot(c, base, &s, &i)) return -1;
  if (s->lease_epoch == 0) return -1;
  bastion_cap_t d;
  if (bastion_derive(c, base, 0xfff, &d) != 0) return -1;
  struct slot *ds; uint32_t di;
  if (table_get_slot(c, d, &ds, &di)) return -1;
  ds->lease_epoch = c->table_epoch + 32;
  *out = d;
  return 0;
}

int lease_renew_on_carried_use(struct bastion_ctx *c, bastion_cap_t cap, uint32_t extra) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch) {
    s->lease_epoch = c->table_epoch + (extra ? extra : 16);
    return 0;
  }
  return -1;
}

















