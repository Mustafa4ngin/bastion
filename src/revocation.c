#include "internal.h"
#include <string.h>

int ctx_cascade_revoke(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return 0;
  int n = 1;
  table_bump_gen(c, slot);
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg, &ps, &pr);
      if (ps == slot) {
        table_bump_gen(c, i);
        n++;
      }
    }
  }
  return n;
}

int ctx_revoke_with_epoch(struct bastion_ctx *c, uint32_t slot) {
  return ctx_cascade_revoke(c, slot);
}
