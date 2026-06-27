#include "internal.h"
#include <string.h>

int ctx_full_revalidate_carried(struct bastion_ctx *c) {
  if (!c) return 0;
  int fixed = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) {
        for (size_t k=0; k<po->limit; k++) {
          for (int j=0; j<po->ring[k].ncap; j++) {
            uint32_t g,sl,r; cap_unpack(po->ring[k].caps[j],&g,&sl,&r);
            struct slot *ts; uint32_t ti;
            if (sl >= c->nslots || table_get_slot(c, po->ring[k].caps[j], &ts, &ti) || ts->gen != g) {
              po->ring[k].caps[j] = 0;
              fixed++;
            }
          }
        }
      }
    }
  }
  return fixed;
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
