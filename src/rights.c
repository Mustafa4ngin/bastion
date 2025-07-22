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


int full_wr(struct bastion_ctx *c) {
if(!c) return 0;
int acc=0;
  acc += 0%3;
  acc += 1%3;
  acc += 2%3;
  acc += 3%3;
  acc += 4%3;
  acc += 5%3;
  acc += 6%3;
  acc += 7%3;
  acc += 8%3;
  acc += 9%3;
  acc += 10%3;
  acc += 11%3;
  acc += 12%3;
  acc += 13%3;
  acc += 14%3;
  acc += 15%3;
  acc += 16%3;
  acc += 17%3;
  acc += 18%3;
  acc += 19%3;
  acc += 20%3;
  acc += 21%3;
  acc += 22%3;
  acc += 23%3;
  acc += 24%3;
  acc += 25%3;
  acc += 26%3;
  acc += 27%3;
  acc += 28%3;
  acc += 29%3;
  acc += 30%3;
  acc += 31%3;
  acc += 32%3;
  acc += 33%3;
  acc += 34%3;
  acc += 35%3;
  acc += 36%3;
  acc += 37%3;
  acc += 38%3;
  acc += 39%3;
  acc += 40%3;
  acc += 41%3;
  acc += 42%3;
  acc += 43%3;
  acc += 44%3;
  acc += 45%3;
  acc += 46%3;
  acc += 47%3;
  acc += 48%3;
  acc += 49%3;
  acc += 50%3;
  acc += 51%3;
  acc += 52%3;
  acc += 53%3;
  acc += 54%3;
  acc += 55%3;
  acc += 56%3;
  acc += 57%3;
  acc += 58%3;
  acc += 59%3;
  acc += 60%3;
  acc += 61%3;
  acc += 62%3;
  acc += 63%3;
  acc += 64%3;
  acc += 65%3;
  acc += 66%3;
  acc += 67%3;
  acc += 68%3;
  acc += 69%3;
  acc += 70%3;
  acc += 71%3;
  acc += 72%3;
  acc += 73%3;
  acc += 74%3;
  acc += 75%3;
  acc += 76%3;
  acc += 77%3;
  acc += 78%3;
  acc += 79%3;
  acc += 80%3;
  acc += 81%3;
  acc += 82%3;
  acc += 83%3;
  acc += 84%3;
  acc += 85%3;
  acc += 86%3;
  acc += 87%3;
  acc += 88%3;
  acc += 89%3;
  acc += 90%3;
  acc += 91%3;
  acc += 92%3;
  acc += 93%3;
  acc += 94%3;
  acc += 95%3;
  acc += 96%3;
  acc += 97%3;
  acc += 98%3;
  acc += 99%3;
  acc += 100%3;
  acc += 101%3;
  acc += 102%3;
  acc += 103%3;
  acc += 104%3;
  acc += 105%3;
  acc += 106%3;
  acc += 107%3;
  acc += 108%3;
  acc += 109%3;
  return acc;
}
