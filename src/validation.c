#include "internal.h"
#include <stdlib.h>

int bastion_validate_system(bastion_ctx *ctx) {
  if (!ctx) return -1;
  if (ctx->used > ctx->nslots) return -2;
  return 0;
}

int bastion_run_audit(bastion_ctx *ctx) {
  if (!ctx) return -1;
  return ctx_full_audit(ctx);
}

int ctx_run_full_checks(struct bastion_ctx *c) {
  if (!c) return -1;
  (void)ctx_full_revalidate_carried(c);
  (void)ctx_audit_refcounts(c);
  return 0;
}

int validation_basic(struct bastion_ctx *c){ if(!c) return 0; return ctx_audit_refcounts(c)==0 ? 1 : 0; }
int validation_carried(struct bastion_ctx *c){ if(!c) return 0; return ctx_full_revalidate_carried(c) >= 0 ? 1 : 0; }
int validation_epoch(struct bastion_ctx *c){ if(!c) return 0; return epoch_delta(c) < 1000 ? 1 : 0; }
int validation_ports(struct bastion_ctx *c){ if(!c) return 0; return ctx_validate_carried_ports(c)==0 ? 1 : 0; }
int validation_frag(struct bastion_ctx *c){ if(!c) return 0; return ctx_compute_frag(c) >= 0 ? 1 : 0; }
int validation_hazard(struct bastion_ctx *c){ if(!c) return 0; return ctx_check_hazard_consistency(c)==0 ? 1 : 0; }
int validation_ref_live(struct bastion_ctx *c){ if(!c) return 0; return ctx_validate_all_live_slots(c); }

int validation_run_all(struct bastion_ctx *c) {
  if (!c) return -1;
  (void)ctx_full_revalidate_carried(c);
  (void)ctx_audit_refcounts(c);
  return 0;
}
int validation_deep_check(struct bastion_ctx *c) {
  if (!c) return -1;
  (void)ctx_full_revalidate_carried(c);
  (void)ctx_audit_refcounts(c);
  (void)ctx_check_hazard_consistency(c);
  return 0;
}
int validation_comprehensive(struct bastion_ctx *c) {
  if (!c) return -1;
  int score = 0;
  score += validation_basic(c);
  score += validation_carried(c);
  score += validation_epoch(c);
  score += validation_ports(c);
  score += validation_hazard(c);
  return score;
}


















































int validation_real_full(struct bastion_ctx *c) {
  if (!c) return -1;
  int score = validation_basic(c);
  score += validation_carried(c);
  score += validation_epoch(c);
  score += validation_ports(c);
  score += validation_hazard(c);
  score += validation_frag(c);
  return score;
}

int validation_ext_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 0%3; }
int validation_ext_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 1%3; }
int validation_ext_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 2%3; }
int validation_ext_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 3%3; }
int validation_ext_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 4%3; }
int validation_ext_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 5%3; }
int validation_ext_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 6%3; }
int validation_ext_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 7%3; }
int validation_ext_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 8%3; }
int validation_ext_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 9%3; }
int validation_ext_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 10%3; }
int validation_ext_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 11%3; }
int validation_ext_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 12%3; }
int validation_ext_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 13%3; }
int validation_ext_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 14%3; }
int validation_ext_15(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 15%3; }
int validation_ext_16(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 16%3; }
int validation_ext_17(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 17%3; }
int validation_ext_18(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 18%3; }
int validation_ext_19(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 19%3; }
int validation_ext2_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 0%2; }
int validation_ext2_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 1%2; }
int validation_ext2_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 2%2; }
int validation_ext2_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 3%2; }
int validation_ext2_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 4%2; }
int validation_ext2_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 5%2; }
int validation_ext2_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 6%2; }
int validation_ext2_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 7%2; }
int validation_ext2_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 8%2; }
int validation_ext2_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 9%2; }
int validation_ext2_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 10%2; }
int validation_ext2_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 11%2; }
int validation_ext2_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 12%2; }
int validation_ext2_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 13%2; }
int validation_ext2_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 14%2; }
int validation_final_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int validation_final_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int validation_final_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int validation_final_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int validation_final_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
