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



int extra_audit_variant_0(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_1(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_2(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_3(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_4(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_5(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_6(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_7(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_8(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_9(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_10(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_11(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_12(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_13(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_14(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_15(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_16(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_17(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_18(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_19(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_20(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_21(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_22(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_23(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_24(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_25(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_26(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_27(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_28(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_29(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_30(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_31(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_32(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_33(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_34(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_35(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_36(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_37(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_38(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_39(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_40(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_41(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_42(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_43(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_44(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_45(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_46(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_47(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_48(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_49(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_50(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_51(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_52(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_53(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_54(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_55(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_56(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_57(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_58(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_59(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_60(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_61(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_62(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_63(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_64(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_65(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_66(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_67(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_68(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_69(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_70(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_71(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_72(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_73(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_74(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_75(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_76(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_77(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_78(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_79(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_80(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_81(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_82(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
int extra_audit_variant_83(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 6;
}
int extra_audit_variant_84(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 0;
}
int extra_audit_variant_85(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 1;
}
int extra_audit_variant_86(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 2;
}
int extra_audit_variant_87(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 3;
}
int extra_audit_variant_88(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 4;
}
int extra_audit_variant_89(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t j = 0; j < c->nslots; j++) {
    if (c->slots[j].gen) {
      if (c->slots[j].ref == 0) issues++;
      if (c->slots[j].parent) issues += (j & 1);
    }
  }
  return issues + 5;
}
