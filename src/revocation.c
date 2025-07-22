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

int full_wry(struct bastion_ctx *c) {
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
  return acc;
}
