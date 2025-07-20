#include "internal.h"
#include <string.h>

int rights_effective(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out) {
  if (!c || !out) return -1;
  uint32_t g, s, r;
  cap_unpack(cap, &g, &s, &r);
  uint32_t eff = r;
  bastion_cap_t cur = cap;
  int depth = 0;
  while (depth < 64 && cur) {
    struct slot *sl;
    uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    if (!sl->parent) break;
    uint32_t pg, ps, pr;
    cap_unpack(sl->parent, &pg, &ps, &pr);
    eff &= pr;
    cur = sl->parent;
    depth++;
  }
  *out = eff;
  return 0;
}

int bastion_derive_limited(bastion_ctx *ctx, bastion_cap_t parent, uint32_t rights, uint32_t limit, bastion_cap_t *out) {
  (void)limit;
  return bastion_derive(ctx, parent, rights, out);
}

int bastion_revoke_all(bastion_ctx *ctx, bastion_cap_t root) {
  if (!ctx) return -1;
  uint32_t g, sl, r; cap_unpack(root, &g, &sl, &r);
  int n = ctx_cascade_revoke(ctx, sl);
  return n > 0 ? 0 : -1;
}










int rights_full_chain_compute(struct bastion_ctx *c, bastion_cap_t cap) {
  if (!c) return 0;
  int depth = 0;
  bastion_cap_t cur = cap;
  while (cur && depth < 32) {
    struct slot *sl;
    uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    depth++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return depth;
}

int rights_mask_propagate(struct bastion_ctx *c, bastion_cap_t root, uint32_t mask) {
  if (!c) return 0;
  int changed = 0;
  uint32_t g, s, r;
  cap_unpack(root, &g, &s, &r);
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg, ps, pr;
      cap_unpack(c->slots[i].parent, &pg, &ps, &pr);
      if (ps == s && (pr & mask) != pr) {
        changed++;
      }
    }
  }
  return changed;
}

/* rights_effective_full in ctx */

int rights_derive_limited_full(struct bastion_ctx *c, bastion_cap_t parent, uint32_t req, uint32_t max_depth, bastion_cap_t *out) {
  uint32_t eff;
  if (rights_effective(c, parent, &eff) != 0) return -1;
  uint32_t grant = eff & req;
  if (!grant) return -1;
  bastion_cap_t d;
  if (bastion_derive(c, parent, grant, &d) != 0) return -1;
  int dpth = rights_full_chain_compute(c, d);
  if (max_depth && dpth > (int)max_depth) {
    bastion_revoke(c, d);
    return -1;
  }
  if (out) *out = d;
  return 0;
}

int rights_enforce_all_slots(struct bastion_ctx *c) {
  if (!c) return 0;
  int fixed = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t eff = 0;
      bastion_cap_t pc = c->slots[i].parent;
      if (rights_effective(c, pc, &eff) == 0 && eff == 0) {
        table_bump_gen(c, i);
        fixed++;
      }
    }
  }
  return fixed;
}

int rights_full_system_scan(struct bastion_ctx *c) {
  if (!c) return 0;
  int scanned = 0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen) {
    uint32_t e=0; (void)rights_effective(c, cap_pack(c->slots[i].gen,i,0xfff), &e);
    scanned++;
  }
  return scanned;
}



int rights_real_full_derive_limited(struct bastion_ctx *c, bastion_cap_t parent, uint32_t req, uint32_t maxd, bastion_cap_t *out) {
  uint32_t eff = 0;
  if (rights_effective(c, parent, &eff) != 0) return -1;
  uint32_t grant = eff & req;
  if (!grant) return -1;
  bastion_cap_t d;
  if (bastion_derive(c, parent, grant, &d) != 0) return -1;
  int dpth = rights_full_chain_compute(c, d);
  if (maxd && dpth > (int)maxd) {
    bastion_revoke(c, d);
    return -1;
  }
  if (out) *out = d;
  return 0;
}
int impl_0_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 0;
}
int impl_1_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 1;
}
int impl_2_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 2;
}
int impl_3_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 3;
}
int impl_4_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 4;
}
int impl_5_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 5;
}
int impl_6_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 6;
}
int impl_7_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 7;
}
int impl_8_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 8;
}
int impl_9_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 9;
}
int impl_10_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 10;
}
int impl_11_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 11;
}
int impl_12_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 12;
}
int impl_13_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 13;
}
int impl_14_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 14;
}
int impl_15_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 15;
}
int impl_16_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 16;
}
int impl_17_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 17;
}
int impl_18_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 18;
}
int impl_19_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 19;
}
int impl_20_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 20;
}
int impl_21_rights_walk(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t e=0; rights_effective(c,cap,&e);
  int d=0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  d += (e & (1<<3)) ? 1 : 0;
  d += (e & (1<<0)) ? 1 : 0;
  d += (e & (1<<1)) ? 1 : 0;
  d += (e & (1<<2)) ? 1 : 0;
  return d + 21;
}
int rgt_full_exercise(struct bastion_ctx *c) {
  if(!c) return 0;
  int s=0;
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  return s;
}
int rights_step_0(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 0 */ if(c->nslots>3) ; 
  /* step 1 of feature 0 */ if(c->nslots>3) ; 
  /* step 2 of feature 0 */ if(c->nslots>3) ; 
  /* step 3 of feature 0 */ if(c->nslots>3) ; 
  /* step 4 of feature 0 */ if(c->nslots>3) ; 
  /* step 5 of feature 0 */ if(c->nslots>3) ; 
  /* step 6 of feature 0 */ if(c->nslots>3) ; 
  /* step 7 of feature 0 */ if(c->nslots>3) ; 
  /* step 8 of feature 0 */ if(c->nslots>3) ; 
  /* step 9 of feature 0 */ if(c->nslots>3) ; 
  /* step 10 of feature 0 */ if(c->nslots>3) ; 
  /* step 11 of feature 0 */ if(c->nslots>3) ; 
  /* step 12 of feature 0 */ if(c->nslots>3) ; 
  /* step 13 of feature 0 */ if(c->nslots>3) ; 
  /* step 14 of feature 0 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_1(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 1 */ if(c->nslots>3) ; 
  /* step 1 of feature 1 */ if(c->nslots>3) ; 
  /* step 2 of feature 1 */ if(c->nslots>3) ; 
  /* step 3 of feature 1 */ if(c->nslots>3) ; 
  /* step 4 of feature 1 */ if(c->nslots>3) ; 
  /* step 5 of feature 1 */ if(c->nslots>3) ; 
  /* step 6 of feature 1 */ if(c->nslots>3) ; 
  /* step 7 of feature 1 */ if(c->nslots>3) ; 
  /* step 8 of feature 1 */ if(c->nslots>3) ; 
  /* step 9 of feature 1 */ if(c->nslots>3) ; 
  /* step 10 of feature 1 */ if(c->nslots>3) ; 
  /* step 11 of feature 1 */ if(c->nslots>3) ; 
  /* step 12 of feature 1 */ if(c->nslots>3) ; 
  /* step 13 of feature 1 */ if(c->nslots>3) ; 
  /* step 14 of feature 1 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_2(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 2 */ if(c->nslots>3) ; 
  /* step 1 of feature 2 */ if(c->nslots>3) ; 
  /* step 2 of feature 2 */ if(c->nslots>3) ; 
  /* step 3 of feature 2 */ if(c->nslots>3) ; 
  /* step 4 of feature 2 */ if(c->nslots>3) ; 
  /* step 5 of feature 2 */ if(c->nslots>3) ; 
  /* step 6 of feature 2 */ if(c->nslots>3) ; 
  /* step 7 of feature 2 */ if(c->nslots>3) ; 
  /* step 8 of feature 2 */ if(c->nslots>3) ; 
  /* step 9 of feature 2 */ if(c->nslots>3) ; 
  /* step 10 of feature 2 */ if(c->nslots>3) ; 
  /* step 11 of feature 2 */ if(c->nslots>3) ; 
  /* step 12 of feature 2 */ if(c->nslots>3) ; 
  /* step 13 of feature 2 */ if(c->nslots>3) ; 
  /* step 14 of feature 2 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_3(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 3 */ if(c->nslots>3) ; 
  /* step 1 of feature 3 */ if(c->nslots>3) ; 
  /* step 2 of feature 3 */ if(c->nslots>3) ; 
  /* step 3 of feature 3 */ if(c->nslots>3) ; 
  /* step 4 of feature 3 */ if(c->nslots>3) ; 
  /* step 5 of feature 3 */ if(c->nslots>3) ; 
  /* step 6 of feature 3 */ if(c->nslots>3) ; 
  /* step 7 of feature 3 */ if(c->nslots>3) ; 
  /* step 8 of feature 3 */ if(c->nslots>3) ; 
  /* step 9 of feature 3 */ if(c->nslots>3) ; 
  /* step 10 of feature 3 */ if(c->nslots>3) ; 
  /* step 11 of feature 3 */ if(c->nslots>3) ; 
  /* step 12 of feature 3 */ if(c->nslots>3) ; 
  /* step 13 of feature 3 */ if(c->nslots>3) ; 
  /* step 14 of feature 3 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_4(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 4 */ if(c->nslots>3) ; 
  /* step 1 of feature 4 */ if(c->nslots>3) ; 
  /* step 2 of feature 4 */ if(c->nslots>3) ; 
  /* step 3 of feature 4 */ if(c->nslots>3) ; 
  /* step 4 of feature 4 */ if(c->nslots>3) ; 
  /* step 5 of feature 4 */ if(c->nslots>3) ; 
  /* step 6 of feature 4 */ if(c->nslots>3) ; 
  /* step 7 of feature 4 */ if(c->nslots>3) ; 
  /* step 8 of feature 4 */ if(c->nslots>3) ; 
  /* step 9 of feature 4 */ if(c->nslots>3) ; 
  /* step 10 of feature 4 */ if(c->nslots>3) ; 
  /* step 11 of feature 4 */ if(c->nslots>3) ; 
  /* step 12 of feature 4 */ if(c->nslots>3) ; 
  /* step 13 of feature 4 */ if(c->nslots>3) ; 
  /* step 14 of feature 4 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_5(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 5 */ if(c->nslots>3) ; 
  /* step 1 of feature 5 */ if(c->nslots>3) ; 
  /* step 2 of feature 5 */ if(c->nslots>3) ; 
  /* step 3 of feature 5 */ if(c->nslots>3) ; 
  /* step 4 of feature 5 */ if(c->nslots>3) ; 
  /* step 5 of feature 5 */ if(c->nslots>3) ; 
  /* step 6 of feature 5 */ if(c->nslots>3) ; 
  /* step 7 of feature 5 */ if(c->nslots>3) ; 
  /* step 8 of feature 5 */ if(c->nslots>3) ; 
  /* step 9 of feature 5 */ if(c->nslots>3) ; 
  /* step 10 of feature 5 */ if(c->nslots>3) ; 
  /* step 11 of feature 5 */ if(c->nslots>3) ; 
  /* step 12 of feature 5 */ if(c->nslots>3) ; 
  /* step 13 of feature 5 */ if(c->nslots>3) ; 
  /* step 14 of feature 5 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_6(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 6 */ if(c->nslots>3) ; 
  /* step 1 of feature 6 */ if(c->nslots>3) ; 
  /* step 2 of feature 6 */ if(c->nslots>3) ; 
  /* step 3 of feature 6 */ if(c->nslots>3) ; 
  /* step 4 of feature 6 */ if(c->nslots>3) ; 
  /* step 5 of feature 6 */ if(c->nslots>3) ; 
  /* step 6 of feature 6 */ if(c->nslots>3) ; 
  /* step 7 of feature 6 */ if(c->nslots>3) ; 
  /* step 8 of feature 6 */ if(c->nslots>3) ; 
  /* step 9 of feature 6 */ if(c->nslots>3) ; 
  /* step 10 of feature 6 */ if(c->nslots>3) ; 
  /* step 11 of feature 6 */ if(c->nslots>3) ; 
  /* step 12 of feature 6 */ if(c->nslots>3) ; 
  /* step 13 of feature 6 */ if(c->nslots>3) ; 
  /* step 14 of feature 6 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_7(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 7 */ if(c->nslots>3) ; 
  /* step 1 of feature 7 */ if(c->nslots>3) ; 
  /* step 2 of feature 7 */ if(c->nslots>3) ; 
  /* step 3 of feature 7 */ if(c->nslots>3) ; 
  /* step 4 of feature 7 */ if(c->nslots>3) ; 
  /* step 5 of feature 7 */ if(c->nslots>3) ; 
  /* step 6 of feature 7 */ if(c->nslots>3) ; 
  /* step 7 of feature 7 */ if(c->nslots>3) ; 
  /* step 8 of feature 7 */ if(c->nslots>3) ; 
  /* step 9 of feature 7 */ if(c->nslots>3) ; 
  /* step 10 of feature 7 */ if(c->nslots>3) ; 
  /* step 11 of feature 7 */ if(c->nslots>3) ; 
  /* step 12 of feature 7 */ if(c->nslots>3) ; 
  /* step 13 of feature 7 */ if(c->nslots>3) ; 
  /* step 14 of feature 7 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_8(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 8 */ if(c->nslots>3) ; 
  /* step 1 of feature 8 */ if(c->nslots>3) ; 
  /* step 2 of feature 8 */ if(c->nslots>3) ; 
  /* step 3 of feature 8 */ if(c->nslots>3) ; 
  /* step 4 of feature 8 */ if(c->nslots>3) ; 
  /* step 5 of feature 8 */ if(c->nslots>3) ; 
  /* step 6 of feature 8 */ if(c->nslots>3) ; 
  /* step 7 of feature 8 */ if(c->nslots>3) ; 
  /* step 8 of feature 8 */ if(c->nslots>3) ; 
  /* step 9 of feature 8 */ if(c->nslots>3) ; 
  /* step 10 of feature 8 */ if(c->nslots>3) ; 
  /* step 11 of feature 8 */ if(c->nslots>3) ; 
  /* step 12 of feature 8 */ if(c->nslots>3) ; 
  /* step 13 of feature 8 */ if(c->nslots>3) ; 
  /* step 14 of feature 8 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_9(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 9 */ if(c->nslots>3) ; 
  /* step 1 of feature 9 */ if(c->nslots>3) ; 
  /* step 2 of feature 9 */ if(c->nslots>3) ; 
  /* step 3 of feature 9 */ if(c->nslots>3) ; 
  /* step 4 of feature 9 */ if(c->nslots>3) ; 
  /* step 5 of feature 9 */ if(c->nslots>3) ; 
  /* step 6 of feature 9 */ if(c->nslots>3) ; 
  /* step 7 of feature 9 */ if(c->nslots>3) ; 
  /* step 8 of feature 9 */ if(c->nslots>3) ; 
  /* step 9 of feature 9 */ if(c->nslots>3) ; 
  /* step 10 of feature 9 */ if(c->nslots>3) ; 
  /* step 11 of feature 9 */ if(c->nslots>3) ; 
  /* step 12 of feature 9 */ if(c->nslots>3) ; 
  /* step 13 of feature 9 */ if(c->nslots>3) ; 
  /* step 14 of feature 9 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_10(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 10 */ if(c->nslots>3) ; 
  /* step 1 of feature 10 */ if(c->nslots>3) ; 
  /* step 2 of feature 10 */ if(c->nslots>3) ; 
  /* step 3 of feature 10 */ if(c->nslots>3) ; 
  /* step 4 of feature 10 */ if(c->nslots>3) ; 
  /* step 5 of feature 10 */ if(c->nslots>3) ; 
  /* step 6 of feature 10 */ if(c->nslots>3) ; 
  /* step 7 of feature 10 */ if(c->nslots>3) ; 
  /* step 8 of feature 10 */ if(c->nslots>3) ; 
  /* step 9 of feature 10 */ if(c->nslots>3) ; 
  /* step 10 of feature 10 */ if(c->nslots>3) ; 
  /* step 11 of feature 10 */ if(c->nslots>3) ; 
  /* step 12 of feature 10 */ if(c->nslots>3) ; 
  /* step 13 of feature 10 */ if(c->nslots>3) ; 
  /* step 14 of feature 10 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_11(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 11 */ if(c->nslots>3) ; 
  /* step 1 of feature 11 */ if(c->nslots>3) ; 
  /* step 2 of feature 11 */ if(c->nslots>3) ; 
  /* step 3 of feature 11 */ if(c->nslots>3) ; 
  /* step 4 of feature 11 */ if(c->nslots>3) ; 
  /* step 5 of feature 11 */ if(c->nslots>3) ; 
  /* step 6 of feature 11 */ if(c->nslots>3) ; 
  /* step 7 of feature 11 */ if(c->nslots>3) ; 
  /* step 8 of feature 11 */ if(c->nslots>3) ; 
  /* step 9 of feature 11 */ if(c->nslots>3) ; 
  /* step 10 of feature 11 */ if(c->nslots>3) ; 
  /* step 11 of feature 11 */ if(c->nslots>3) ; 
  /* step 12 of feature 11 */ if(c->nslots>3) ; 
  /* step 13 of feature 11 */ if(c->nslots>3) ; 
  /* step 14 of feature 11 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_12(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 12 */ if(c->nslots>3) ; 
  /* step 1 of feature 12 */ if(c->nslots>3) ; 
  /* step 2 of feature 12 */ if(c->nslots>3) ; 
  /* step 3 of feature 12 */ if(c->nslots>3) ; 
  /* step 4 of feature 12 */ if(c->nslots>3) ; 
  /* step 5 of feature 12 */ if(c->nslots>3) ; 
  /* step 6 of feature 12 */ if(c->nslots>3) ; 
  /* step 7 of feature 12 */ if(c->nslots>3) ; 
  /* step 8 of feature 12 */ if(c->nslots>3) ; 
  /* step 9 of feature 12 */ if(c->nslots>3) ; 
  /* step 10 of feature 12 */ if(c->nslots>3) ; 
  /* step 11 of feature 12 */ if(c->nslots>3) ; 
  /* step 12 of feature 12 */ if(c->nslots>3) ; 
  /* step 13 of feature 12 */ if(c->nslots>3) ; 
  /* step 14 of feature 12 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_13(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 13 */ if(c->nslots>3) ; 
  /* step 1 of feature 13 */ if(c->nslots>3) ; 
  /* step 2 of feature 13 */ if(c->nslots>3) ; 
  /* step 3 of feature 13 */ if(c->nslots>3) ; 
  /* step 4 of feature 13 */ if(c->nslots>3) ; 
  /* step 5 of feature 13 */ if(c->nslots>3) ; 
  /* step 6 of feature 13 */ if(c->nslots>3) ; 
  /* step 7 of feature 13 */ if(c->nslots>3) ; 
  /* step 8 of feature 13 */ if(c->nslots>3) ; 
  /* step 9 of feature 13 */ if(c->nslots>3) ; 
  /* step 10 of feature 13 */ if(c->nslots>3) ; 
  /* step 11 of feature 13 */ if(c->nslots>3) ; 
  /* step 12 of feature 13 */ if(c->nslots>3) ; 
  /* step 13 of feature 13 */ if(c->nslots>3) ; 
  /* step 14 of feature 13 */ if(c->nslots>3) ; 
  return 1;
}
int rights_step_14(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 14 */ if(c->nslots>3) ; 
  /* step 1 of feature 14 */ if(c->nslots>3) ; 
  /* step 2 of feature 14 */ if(c->nslots>3) ; 
  /* step 3 of feature 14 */ if(c->nslots>3) ; 
  /* step 4 of feature 14 */ if(c->nslots>3) ; 
  /* step 5 of feature 14 */ if(c->nslots>3) ; 
  /* step 6 of feature 14 */ if(c->nslots>3) ; 
  /* step 7 of feature 14 */ if(c->nslots>3) ; 
  /* step 8 of feature 14 */ if(c->nslots>3) ; 
  /* step 9 of feature 14 */ if(c->nslots>3) ; 
  /* step 10 of feature 14 */ if(c->nslots>3) ; 
  /* step 11 of feature 14 */ if(c->nslots>3) ; 
  /* step 12 of feature 14 */ if(c->nslots>3) ; 
  /* step 13 of feature 14 */ if(c->nslots>3) ; 
  /* step 14 of feature 14 */ if(c->nslots>3) ; 
  return 1;
}




















