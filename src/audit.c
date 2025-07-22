#include "internal.h"
#include <string.h>

int bastion_audit(bastion_ctx *ctx) {
  if (!ctx) return -1;
  int issues = 0;
  for (uint32_t i=0; i<ctx->nslots; i++) {
    if (ctx->slots[i].gen && ctx->slots[i].ref == 0) issues++;
  }
  issues += ctx_full_revalidate_carried(ctx);
  return issues;
}

int audit_full_passes(struct bastion_ctx *c) {
  if (!c) return 0;
  return bastion_audit(c) + carried_epoch_decay(c);
}

int audit_deep_derivation(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      bastion_cap_t p = c->slots[i].parent;
      int depth = 0;
      while (p && depth < 32) {
        struct slot *sl;
        uint32_t si;
        if (table_get_slot(c, p, &sl, &si)) { issues++; break; }
        if (!sl->parent) break;
        p = sl->parent;
        depth++;
      }
    }
  }
  return issues;
}

int audit_carried_epoch(struct bastion_ctx *c) {
  if (!c) return 0;
  int stale = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) {
        size_t pos = po->head;
        for (size_t k=0; k<po->count; k++) {
          if (po->ring[pos].epoch_when_queued + 10 < c->table_epoch) stale++;
          pos = (pos+1)%po->limit;
        }
      }
    }
  }
  return stale;
}

int audit_parent_validity(struct bastion_ctx *c) {
  if (!c) return 0;
  int bad = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (!c->slots[i].gen || !c->slots[i].parent) continue;
    uint32_t pg, ps, pr;
    cap_unpack(c->slots[i].parent, &pg, &ps, &pr);
    struct slot *psl; uint32_t pi;
    if (ps >= c->nslots || table_get_slot(c, c->slots[i].parent, &psl, &pi) || psl->gen == 0 || psl->gen != pg) {
      bad++;
    }
  }
  return bad;
}

int audit_refcount_consistency(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  uint32_t live = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen) {
      live++;
      if (c->slots[i].ref == 0) issues++;
    }
  }
  if (c->used != live) issues++;
  return issues;
}

int audit_hazard_integrity(struct bastion_ctx *c) {
  if (!c) return 0;
  int bad = 0;
  for (int i=0; i<64; i++) {
    if (c->hazard_active[i]) {
      uint32_t g, s, r;
      cap_unpack(c->hazards[i], &g, &s, &r);
      struct slot *sl; uint32_t si;
      if (s >= c->nslots || table_get_slot(c, c->hazards[i], &sl, &si) || sl->gen != g) bad++;
    }
  }
  return bad;
}

int audit_lease_consistency(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  uint32_t counted = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch) {
      counted++;
      if (c->slots[i].lease_epoch >= c->table_epoch + 100) issues++;
    }
  }
  if (counted != c->lease_count) issues++;
  return issues;
}

int audit_epoch_monotonic(struct bastion_ctx *c) {
  if (!c) return 0;
  if (c->table_epoch < c->last_growth_epoch) return 1;
  return 0;
}

int bastion_ctx_audit_full(struct bastion_ctx *c) {
  if (!c) return -1;
  int total = bastion_audit(c);
  total += audit_deep_derivation(c);
  total += audit_carried_epoch(c);
  total += audit_parent_validity(c);
  total += audit_refcount_consistency(c);
  total += audit_hazard_integrity(c);
  total += audit_lease_consistency(c);
  total += audit_epoch_monotonic(c);
  return total;
}

int audit_derivation_consistency(struct bastion_ctx *c) {
  return audit_deep_derivation(c);
}



int full_aud(struct bastion_ctx *c) {
if(!c) return 0;
int acc = bastion_audit(c);
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  if(c->slots[0].gen && c->slots[0].ref==0) acc++;
  if(c->slots[1].gen && c->slots[1].ref==0) acc++;
  if(c->slots[2].gen && c->slots[2].ref==0) acc++;
  if(c->slots[3].gen && c->slots[3].ref==0) acc++;
  if(c->slots[4].gen && c->slots[4].ref==0) acc++;
  if(c->slots[5].gen && c->slots[5].ref==0) acc++;
  if(c->slots[6].gen && c->slots[6].ref==0) acc++;
  if(c->slots[7].gen && c->slots[7].ref==0) acc++;
  if(c->slots[8].gen && c->slots[8].ref==0) acc++;
  if(c->slots[9].gen && c->slots[9].ref==0) acc++;
  return acc;
}
