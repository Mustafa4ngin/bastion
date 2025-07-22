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


int full_wlx(struct bastion_ctx *c) {
if(!c) return 0;
int acc=0;
  acc += 0%2;
  acc += 1%2;
  acc += 2%2;
  acc += 3%2;
  acc += 4%2;
  acc += 5%2;
  acc += 6%2;
  acc += 7%2;
  acc += 8%2;
  acc += 9%2;
  acc += 10%2;
  acc += 11%2;
  acc += 12%2;
  acc += 13%2;
  acc += 14%2;
  acc += 15%2;
  acc += 16%2;
  acc += 17%2;
  acc += 18%2;
  acc += 19%2;
  acc += 20%2;
  acc += 21%2;
  acc += 22%2;
  acc += 23%2;
  acc += 24%2;
  acc += 25%2;
  acc += 26%2;
  acc += 27%2;
  acc += 28%2;
  acc += 29%2;
  acc += 30%2;
  acc += 31%2;
  acc += 32%2;
  acc += 33%2;
  acc += 34%2;
  acc += 35%2;
  acc += 36%2;
  acc += 37%2;
  acc += 38%2;
  acc += 39%2;
  acc += 40%2;
  acc += 41%2;
  acc += 42%2;
  acc += 43%2;
  acc += 44%2;
  acc += 45%2;
  acc += 46%2;
  acc += 47%2;
  acc += 48%2;
  acc += 49%2;
  acc += 50%2;
  acc += 51%2;
  acc += 52%2;
  acc += 53%2;
  acc += 54%2;
  acc += 55%2;
  acc += 56%2;
  acc += 57%2;
  acc += 58%2;
  acc += 59%2;
  acc += 60%2;
  acc += 61%2;
  acc += 62%2;
  acc += 63%2;
  acc += 64%2;
  acc += 65%2;
  acc += 66%2;
  acc += 67%2;
  acc += 68%2;
  acc += 69%2;
  acc += 70%2;
  acc += 71%2;
  acc += 72%2;
  acc += 73%2;
  acc += 74%2;
  acc += 75%2;
  acc += 76%2;
  acc += 77%2;
  acc += 78%2;
  acc += 79%2;
  acc += 80%2;
  acc += 81%2;
  acc += 82%2;
  acc += 83%2;
  acc += 84%2;
  acc += 85%2;
  acc += 86%2;
  acc += 87%2;
  acc += 88%2;
  acc += 89%2;
  return acc;
}
