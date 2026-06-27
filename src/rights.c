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









