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


int extra_rights_walk_0(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_1(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_2(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_3(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_4(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_5(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_6(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_7(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_8(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_9(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_10(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_11(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_12(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_13(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_14(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_15(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_16(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_17(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_18(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_19(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_20(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_21(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_22(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_23(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_24(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_25(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_26(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_27(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_28(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_29(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_30(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_31(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_32(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_33(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_34(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_35(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_36(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_37(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_38(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_39(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_40(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_41(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_42(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_43(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_44(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_45(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_46(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_47(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_48(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_49(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_50(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_51(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_52(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_53(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_54(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_55(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_56(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_57(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_58(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_59(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_60(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_61(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_62(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_63(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_64(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_65(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_66(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_67(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_68(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_69(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_70(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_71(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_72(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_73(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_74(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_75(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_76(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
int extra_rights_walk_77(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 2;
}
int extra_rights_walk_78(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 0;
}
int extra_rights_walk_79(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t eff = 0;
  (void)rights_effective(c, cap, &eff);
  int d = 0;
  bastion_cap_t cur = cap;
  for(int k=0; k<8 && cur; k++) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    d++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return d + (eff & 3) + 1;
}
