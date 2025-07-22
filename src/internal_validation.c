#include "internal.h"
#include <string.h>

int ctx_full_revalidate_carried(struct bastion_ctx *c) {
  extern int ctx_full_revalidate_carried(struct bastion_ctx *c);
  return ctx_full_revalidate_carried(c);
}

int ctx_sweep_carried_stale(struct bastion_ctx *c) { return ctx_full_revalidate_carried(c); }

int ctx_validate_carried_ports(struct bastion_ctx *c) {
  if (!c) return 0;
  int bad=0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen && c->slots[i].type==BASTION_TYPE_PORT && c->slots[i].ref==0) bad++;
  return bad;
}

int ctx_audit_refcounts(struct bastion_ctx *c) {
  if (!c) return 0;
  int bad=0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen && c->slots[i].ref==0) bad++;
  return bad;
}

int ctx_invalidate_all_carried_for_slot(struct bastion_ctx *c, uint32_t s) {
  int inv=0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = c->slots[i].ptr;
      if (po) {
        for (size_t k=0; k<po->limit; k++) {
          for (int j=0; j<po->ring[k].ncap; j++) {
            uint32_t g,ss,rr; cap_unpack(po->ring[k].caps[j],&g,&ss,&rr);
            if (ss == s) { po->ring[k].caps[j] = 0; inv++; }
          }
        }
      }
    }
  }
  return inv;
}

int ctx_remap_carried_caps(struct bastion_ctx *c, uint32_t *old_to_new, uint32_t n) {
  return ctx_full_revalidate_carried(c);
}

int ctx_cascade_revoke(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return 0;
  int n = 1;
  table_bump_gen(c, slot);
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg, &ps, &pr);
      if (ps == slot) { table_bump_gen(c, i); n++; }
    }
  }
  return n;
}

int ctx_validate_all_carried(struct bastion_ctx *c) {
  int v = ctx_full_revalidate_carried(c);
  v += ctx_validate_carried_ports(c);
  return v;
}

int ctx_full_carried_and_parent_check(struct bastion_ctx *c) {
  return ctx_validate_all_carried(c) + ctx_audit_refcounts(c);
}

int full_wiy(struct bastion_ctx *c) {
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
  return acc;
}
