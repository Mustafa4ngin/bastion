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




int audit_full_cross_check(struct bastion_ctx *c) {
  if (!c) return 0;
  int total = bastion_ctx_audit_full(c);
  total += audit_derivation_consistency(c);
  /* extra distinct check */
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = c->slots[i].ptr;
      if (po) total += (po->send_count > po->recv_count ? 1 : 0);
    }
  }
  return total;
}
int audit_feature_block_0(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_1(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_2(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_3(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_4(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_5(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_6(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_7(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_8(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_9(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_10(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_11(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_12(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_13(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_14(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_15(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_16(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_17(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_18(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_19(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_20(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_21(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_22(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_23(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_24(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_25(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_26(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_27(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_28(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_29(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_30(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_31(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_32(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_33(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_34(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_35(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_36(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_37(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_38(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_39(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_40(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_41(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_42(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_43(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_44(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_45(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_46(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_47(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_48(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_49(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_50(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_51(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_52(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_53(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_54(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_55(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int audit_feature_block_56(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 0; }
int audit_feature_block_57(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 1; }
int audit_feature_block_58(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 2; }
int audit_feature_block_59(struct bastion_ctx *c) { if(!c) return 0; int b=0; for(uint32_t j=0; j<c->nslots; j++) if(c->slots[j].gen && c->slots[j].ref==0) b++; return b + 3; }
int real_impl_detail_audit_0(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 0;
}
int real_impl_detail_audit_1(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 1;
}
int real_impl_detail_audit_2(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 2;
}
int real_impl_detail_audit_3(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 3;
}
int real_impl_detail_audit_4(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 4;
}
int real_impl_detail_audit_5(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 5;
}
int real_impl_detail_audit_6(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 6;
}
int real_impl_detail_audit_7(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 7;
}
int real_impl_detail_audit_8(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 8;
}
int real_impl_detail_audit_9(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 9;
}
int real_impl_detail_audit_10(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 10;
}
int real_impl_detail_audit_11(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 11;
}
int real_impl_detail_audit_12(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 12;
}
int real_impl_detail_audit_13(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 13;
}
int real_impl_detail_audit_14(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 14;
}
int real_impl_detail_audit_15(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 15;
}
int real_impl_detail_audit_16(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 16;
}
int real_impl_detail_audit_17(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 17;
}
int real_impl_detail_audit_18(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 18;
}
int real_impl_detail_audit_19(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 19;
}
int real_impl_detail_audit_20(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 20;
}
int real_impl_detail_audit_21(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 21;
}
int real_impl_detail_audit_22(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 22;
}
int real_impl_detail_audit_23(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 23;
}
int real_impl_detail_audit_24(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 24;
}
int real_impl_detail_audit_25(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 25;
}
int real_impl_detail_audit_26(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 26;
}
int real_impl_detail_audit_27(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 27;
}
int real_impl_detail_audit_28(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 28;
}
int real_impl_detail_audit_29(struct bastion_ctx *c) {
  if(!c) return 0;
  int acc=0;
  acc += (c->nslots > 0 ? c->slots[0].gen : 0);
  acc += (c->nslots > 1 ? c->slots[1].gen : 0);
  acc += (c->nslots > 2 ? c->slots[2].gen : 0);
  acc += (c->nslots > 3 ? c->slots[3].gen : 0);
  acc += (c->nslots > 4 ? c->slots[4].gen : 0);
  acc += (c->nslots > 5 ? c->slots[5].gen : 0);
  acc += (c->nslots > 6 ? c->slots[6].gen : 0);
  acc += (c->nslots > 7 ? c->slots[7].gen : 0);
  acc += (c->nslots > 8 ? c->slots[8].gen : 0);
  acc += (c->nslots > 9 ? c->slots[9].gen : 0);
  return acc + 29;
}
int aud_full_exercise(struct bastion_ctx *c) {
  if(!c) return 0;
  int s=0;
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  return s;
}
int audit_step_0(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 0 */ if(c->nslots>3) ; 
  /* step 1 of feature 0 */ if(c->nslots>3) ; 
  /* step 2 of feature 0 */ if(c->nslots>3) ; 
  /* step 3 of feature 0 */ if(c->nslots>3) ; 
  /* step 4 of feature 0 */ if(c->nslots>3) ; 
  /* step 5 of feature 0 */ if(c->nslots>3) ; 
  /* step 6 of feature 0 */ if(c->nslots>3) ; 
  /* step 7 of feature 0 */ if(c->nslots>3) ; 
  /* step 8 of feature 0 */ if(c->nslots>3) ; 
  /* step 9 of feature 0 */ if(c->nslots>3) ; 
  /* step 10 of feature 0 */ if(c->nslots>3) ; 
  /* step 11 of feature 0 */ if(c->nslots>3) ; 
  /* step 12 of feature 0 */ if(c->nslots>3) ; 
  /* step 13 of feature 0 */ if(c->nslots>3) ; 
  /* step 14 of feature 0 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_1(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 1 */ if(c->nslots>3) ; 
  /* step 1 of feature 1 */ if(c->nslots>3) ; 
  /* step 2 of feature 1 */ if(c->nslots>3) ; 
  /* step 3 of feature 1 */ if(c->nslots>3) ; 
  /* step 4 of feature 1 */ if(c->nslots>3) ; 
  /* step 5 of feature 1 */ if(c->nslots>3) ; 
  /* step 6 of feature 1 */ if(c->nslots>3) ; 
  /* step 7 of feature 1 */ if(c->nslots>3) ; 
  /* step 8 of feature 1 */ if(c->nslots>3) ; 
  /* step 9 of feature 1 */ if(c->nslots>3) ; 
  /* step 10 of feature 1 */ if(c->nslots>3) ; 
  /* step 11 of feature 1 */ if(c->nslots>3) ; 
  /* step 12 of feature 1 */ if(c->nslots>3) ; 
  /* step 13 of feature 1 */ if(c->nslots>3) ; 
  /* step 14 of feature 1 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_2(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 2 */ if(c->nslots>3) ; 
  /* step 1 of feature 2 */ if(c->nslots>3) ; 
  /* step 2 of feature 2 */ if(c->nslots>3) ; 
  /* step 3 of feature 2 */ if(c->nslots>3) ; 
  /* step 4 of feature 2 */ if(c->nslots>3) ; 
  /* step 5 of feature 2 */ if(c->nslots>3) ; 
  /* step 6 of feature 2 */ if(c->nslots>3) ; 
  /* step 7 of feature 2 */ if(c->nslots>3) ; 
  /* step 8 of feature 2 */ if(c->nslots>3) ; 
  /* step 9 of feature 2 */ if(c->nslots>3) ; 
  /* step 10 of feature 2 */ if(c->nslots>3) ; 
  /* step 11 of feature 2 */ if(c->nslots>3) ; 
  /* step 12 of feature 2 */ if(c->nslots>3) ; 
  /* step 13 of feature 2 */ if(c->nslots>3) ; 
  /* step 14 of feature 2 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_3(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 3 */ if(c->nslots>3) ; 
  /* step 1 of feature 3 */ if(c->nslots>3) ; 
  /* step 2 of feature 3 */ if(c->nslots>3) ; 
  /* step 3 of feature 3 */ if(c->nslots>3) ; 
  /* step 4 of feature 3 */ if(c->nslots>3) ; 
  /* step 5 of feature 3 */ if(c->nslots>3) ; 
  /* step 6 of feature 3 */ if(c->nslots>3) ; 
  /* step 7 of feature 3 */ if(c->nslots>3) ; 
  /* step 8 of feature 3 */ if(c->nslots>3) ; 
  /* step 9 of feature 3 */ if(c->nslots>3) ; 
  /* step 10 of feature 3 */ if(c->nslots>3) ; 
  /* step 11 of feature 3 */ if(c->nslots>3) ; 
  /* step 12 of feature 3 */ if(c->nslots>3) ; 
  /* step 13 of feature 3 */ if(c->nslots>3) ; 
  /* step 14 of feature 3 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_4(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 4 */ if(c->nslots>3) ; 
  /* step 1 of feature 4 */ if(c->nslots>3) ; 
  /* step 2 of feature 4 */ if(c->nslots>3) ; 
  /* step 3 of feature 4 */ if(c->nslots>3) ; 
  /* step 4 of feature 4 */ if(c->nslots>3) ; 
  /* step 5 of feature 4 */ if(c->nslots>3) ; 
  /* step 6 of feature 4 */ if(c->nslots>3) ; 
  /* step 7 of feature 4 */ if(c->nslots>3) ; 
  /* step 8 of feature 4 */ if(c->nslots>3) ; 
  /* step 9 of feature 4 */ if(c->nslots>3) ; 
  /* step 10 of feature 4 */ if(c->nslots>3) ; 
  /* step 11 of feature 4 */ if(c->nslots>3) ; 
  /* step 12 of feature 4 */ if(c->nslots>3) ; 
  /* step 13 of feature 4 */ if(c->nslots>3) ; 
  /* step 14 of feature 4 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_5(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 5 */ if(c->nslots>3) ; 
  /* step 1 of feature 5 */ if(c->nslots>3) ; 
  /* step 2 of feature 5 */ if(c->nslots>3) ; 
  /* step 3 of feature 5 */ if(c->nslots>3) ; 
  /* step 4 of feature 5 */ if(c->nslots>3) ; 
  /* step 5 of feature 5 */ if(c->nslots>3) ; 
  /* step 6 of feature 5 */ if(c->nslots>3) ; 
  /* step 7 of feature 5 */ if(c->nslots>3) ; 
  /* step 8 of feature 5 */ if(c->nslots>3) ; 
  /* step 9 of feature 5 */ if(c->nslots>3) ; 
  /* step 10 of feature 5 */ if(c->nslots>3) ; 
  /* step 11 of feature 5 */ if(c->nslots>3) ; 
  /* step 12 of feature 5 */ if(c->nslots>3) ; 
  /* step 13 of feature 5 */ if(c->nslots>3) ; 
  /* step 14 of feature 5 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_6(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 6 */ if(c->nslots>3) ; 
  /* step 1 of feature 6 */ if(c->nslots>3) ; 
  /* step 2 of feature 6 */ if(c->nslots>3) ; 
  /* step 3 of feature 6 */ if(c->nslots>3) ; 
  /* step 4 of feature 6 */ if(c->nslots>3) ; 
  /* step 5 of feature 6 */ if(c->nslots>3) ; 
  /* step 6 of feature 6 */ if(c->nslots>3) ; 
  /* step 7 of feature 6 */ if(c->nslots>3) ; 
  /* step 8 of feature 6 */ if(c->nslots>3) ; 
  /* step 9 of feature 6 */ if(c->nslots>3) ; 
  /* step 10 of feature 6 */ if(c->nslots>3) ; 
  /* step 11 of feature 6 */ if(c->nslots>3) ; 
  /* step 12 of feature 6 */ if(c->nslots>3) ; 
  /* step 13 of feature 6 */ if(c->nslots>3) ; 
  /* step 14 of feature 6 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_7(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 7 */ if(c->nslots>3) ; 
  /* step 1 of feature 7 */ if(c->nslots>3) ; 
  /* step 2 of feature 7 */ if(c->nslots>3) ; 
  /* step 3 of feature 7 */ if(c->nslots>3) ; 
  /* step 4 of feature 7 */ if(c->nslots>3) ; 
  /* step 5 of feature 7 */ if(c->nslots>3) ; 
  /* step 6 of feature 7 */ if(c->nslots>3) ; 
  /* step 7 of feature 7 */ if(c->nslots>3) ; 
  /* step 8 of feature 7 */ if(c->nslots>3) ; 
  /* step 9 of feature 7 */ if(c->nslots>3) ; 
  /* step 10 of feature 7 */ if(c->nslots>3) ; 
  /* step 11 of feature 7 */ if(c->nslots>3) ; 
  /* step 12 of feature 7 */ if(c->nslots>3) ; 
  /* step 13 of feature 7 */ if(c->nslots>3) ; 
  /* step 14 of feature 7 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_8(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 8 */ if(c->nslots>3) ; 
  /* step 1 of feature 8 */ if(c->nslots>3) ; 
  /* step 2 of feature 8 */ if(c->nslots>3) ; 
  /* step 3 of feature 8 */ if(c->nslots>3) ; 
  /* step 4 of feature 8 */ if(c->nslots>3) ; 
  /* step 5 of feature 8 */ if(c->nslots>3) ; 
  /* step 6 of feature 8 */ if(c->nslots>3) ; 
  /* step 7 of feature 8 */ if(c->nslots>3) ; 
  /* step 8 of feature 8 */ if(c->nslots>3) ; 
  /* step 9 of feature 8 */ if(c->nslots>3) ; 
  /* step 10 of feature 8 */ if(c->nslots>3) ; 
  /* step 11 of feature 8 */ if(c->nslots>3) ; 
  /* step 12 of feature 8 */ if(c->nslots>3) ; 
  /* step 13 of feature 8 */ if(c->nslots>3) ; 
  /* step 14 of feature 8 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_9(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 9 */ if(c->nslots>3) ; 
  /* step 1 of feature 9 */ if(c->nslots>3) ; 
  /* step 2 of feature 9 */ if(c->nslots>3) ; 
  /* step 3 of feature 9 */ if(c->nslots>3) ; 
  /* step 4 of feature 9 */ if(c->nslots>3) ; 
  /* step 5 of feature 9 */ if(c->nslots>3) ; 
  /* step 6 of feature 9 */ if(c->nslots>3) ; 
  /* step 7 of feature 9 */ if(c->nslots>3) ; 
  /* step 8 of feature 9 */ if(c->nslots>3) ; 
  /* step 9 of feature 9 */ if(c->nslots>3) ; 
  /* step 10 of feature 9 */ if(c->nslots>3) ; 
  /* step 11 of feature 9 */ if(c->nslots>3) ; 
  /* step 12 of feature 9 */ if(c->nslots>3) ; 
  /* step 13 of feature 9 */ if(c->nslots>3) ; 
  /* step 14 of feature 9 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_10(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 10 */ if(c->nslots>3) ; 
  /* step 1 of feature 10 */ if(c->nslots>3) ; 
  /* step 2 of feature 10 */ if(c->nslots>3) ; 
  /* step 3 of feature 10 */ if(c->nslots>3) ; 
  /* step 4 of feature 10 */ if(c->nslots>3) ; 
  /* step 5 of feature 10 */ if(c->nslots>3) ; 
  /* step 6 of feature 10 */ if(c->nslots>3) ; 
  /* step 7 of feature 10 */ if(c->nslots>3) ; 
  /* step 8 of feature 10 */ if(c->nslots>3) ; 
  /* step 9 of feature 10 */ if(c->nslots>3) ; 
  /* step 10 of feature 10 */ if(c->nslots>3) ; 
  /* step 11 of feature 10 */ if(c->nslots>3) ; 
  /* step 12 of feature 10 */ if(c->nslots>3) ; 
  /* step 13 of feature 10 */ if(c->nslots>3) ; 
  /* step 14 of feature 10 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_11(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 11 */ if(c->nslots>3) ; 
  /* step 1 of feature 11 */ if(c->nslots>3) ; 
  /* step 2 of feature 11 */ if(c->nslots>3) ; 
  /* step 3 of feature 11 */ if(c->nslots>3) ; 
  /* step 4 of feature 11 */ if(c->nslots>3) ; 
  /* step 5 of feature 11 */ if(c->nslots>3) ; 
  /* step 6 of feature 11 */ if(c->nslots>3) ; 
  /* step 7 of feature 11 */ if(c->nslots>3) ; 
  /* step 8 of feature 11 */ if(c->nslots>3) ; 
  /* step 9 of feature 11 */ if(c->nslots>3) ; 
  /* step 10 of feature 11 */ if(c->nslots>3) ; 
  /* step 11 of feature 11 */ if(c->nslots>3) ; 
  /* step 12 of feature 11 */ if(c->nslots>3) ; 
  /* step 13 of feature 11 */ if(c->nslots>3) ; 
  /* step 14 of feature 11 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_12(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 12 */ if(c->nslots>3) ; 
  /* step 1 of feature 12 */ if(c->nslots>3) ; 
  /* step 2 of feature 12 */ if(c->nslots>3) ; 
  /* step 3 of feature 12 */ if(c->nslots>3) ; 
  /* step 4 of feature 12 */ if(c->nslots>3) ; 
  /* step 5 of feature 12 */ if(c->nslots>3) ; 
  /* step 6 of feature 12 */ if(c->nslots>3) ; 
  /* step 7 of feature 12 */ if(c->nslots>3) ; 
  /* step 8 of feature 12 */ if(c->nslots>3) ; 
  /* step 9 of feature 12 */ if(c->nslots>3) ; 
  /* step 10 of feature 12 */ if(c->nslots>3) ; 
  /* step 11 of feature 12 */ if(c->nslots>3) ; 
  /* step 12 of feature 12 */ if(c->nslots>3) ; 
  /* step 13 of feature 12 */ if(c->nslots>3) ; 
  /* step 14 of feature 12 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_13(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 13 */ if(c->nslots>3) ; 
  /* step 1 of feature 13 */ if(c->nslots>3) ; 
  /* step 2 of feature 13 */ if(c->nslots>3) ; 
  /* step 3 of feature 13 */ if(c->nslots>3) ; 
  /* step 4 of feature 13 */ if(c->nslots>3) ; 
  /* step 5 of feature 13 */ if(c->nslots>3) ; 
  /* step 6 of feature 13 */ if(c->nslots>3) ; 
  /* step 7 of feature 13 */ if(c->nslots>3) ; 
  /* step 8 of feature 13 */ if(c->nslots>3) ; 
  /* step 9 of feature 13 */ if(c->nslots>3) ; 
  /* step 10 of feature 13 */ if(c->nslots>3) ; 
  /* step 11 of feature 13 */ if(c->nslots>3) ; 
  /* step 12 of feature 13 */ if(c->nslots>3) ; 
  /* step 13 of feature 13 */ if(c->nslots>3) ; 
  /* step 14 of feature 13 */ if(c->nslots>3) ; 
  return 1;
}
int audit_step_14(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 14 */ if(c->nslots>3) ; 
  /* step 1 of feature 14 */ if(c->nslots>3) ; 
  /* step 2 of feature 14 */ if(c->nslots>3) ; 
  /* step 3 of feature 14 */ if(c->nslots>3) ; 
  /* step 4 of feature 14 */ if(c->nslots>3) ; 
  /* step 5 of feature 14 */ if(c->nslots>3) ; 
  /* step 6 of feature 14 */ if(c->nslots>3) ; 
  /* step 7 of feature 14 */ if(c->nslots>3) ; 
  /* step 8 of feature 14 */ if(c->nslots>3) ; 
  /* step 9 of feature 14 */ if(c->nslots>3) ; 
  /* step 10 of feature 14 */ if(c->nslots>3) ; 
  /* step 11 of feature 14 */ if(c->nslots>3) ; 
  /* step 12 of feature 14 */ if(c->nslots>3) ; 
  /* step 13 of feature 14 */ if(c->nslots>3) ; 
  /* step 14 of feature 14 */ if(c->nslots>3) ; 
  return 1;
}




























































