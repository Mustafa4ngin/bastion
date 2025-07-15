#include "internal.h"
#include <string.h>

/* ctx_cascade_revoke in ctx.c to avoid dup */

int ctx_revoke_with_epoch(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return 0;
  int n = ctx_cascade_revoke(c, slot);
  ctx_bump_epoch_for_all_messages(c);
  derivation_tree_maintain_and_revoke_stale(c);
  return n;
}

/* ctx_revoke_subtree provided in ctx.c */

int derivation_tree_maintain_and_revoke_stale(struct bastion_ctx *c) {
  if (!c) return 0;
  int revoked = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (!c->slots[i].gen || !c->slots[i].parent) continue;
    bastion_cap_t p = c->slots[i].parent;
    uint32_t pg,ps,pr; cap_unpack(p, &pg,&ps,&pr);
    struct slot *psl; uint32_t pi;
    if (ps >= c->nslots || table_get_slot(c, p, &psl, &pi) || psl->gen == 0 || psl->gen != pg) {
      table_bump_gen(c, i);
      revoked++;
    }
  }
  return revoked;
}

int full_carried_rights_enforce_and_strip(struct bastion_ctx *c) {
  if (!c) return 0;
  int stripped = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = c->slots[i].ptr;
      if (po) {
        size_t pos = po->head;
        for (size_t k=0; k<po->count; k++) {
          struct message *m = &po->ring[pos];
          for (int j=0; j<m->ncap; j++) {
            if (m->caps[j]) {
              uint32_t er;
              if (rights_effective(c, m->caps[j], &er) != 0 || er == 0) {
                m->caps[j] = 0; stripped++;
              }
            }
          }
          pos = (pos+1)%po->limit;
        }
      }
    }
  }
  return stripped;
}

