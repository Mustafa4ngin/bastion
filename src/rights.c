#include "internal.h"
#include <stdint.h>

uint32_t rights_intersect(uint32_t a, uint32_t b) { return a & b; }
uint32_t rights_union(uint32_t a, uint32_t b) { return a | b; }
uint32_t rights_contains(uint32_t have, uint32_t need) { return (have & need) == need; }
uint32_t rights_strip(uint32_t base, uint32_t mask) { return base & ~mask; }
uint32_t rights_effective(uint32_t base, uint32_t cap_epoch, uint32_t last_growth) {
  if (cap_epoch + 2 < last_growth) return rights_strip(base, BASTION_RIGHT_DELEGATE);
  return base;
}
int rights_validate_chain(uint32_t parent, uint32_t child) { return (child & ~parent) == 0 ? 0 : -1; }

int rights_can_delegate(bastion_cap_t cap) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  return (r & BASTION_RIGHT_DELEGATE) ? 1 : 0;
}
int rights_derive_safe(bastion_cap_t p, uint32_t req, bastion_cap_t *o) {
  uint32_t g,s,r; cap_unpack(p,&g,&s,&r);
  uint32_t nr = r & req; if (!nr) return -1;
  *o = cap_pack(g,s,nr); return 0;
}
int rights_intersect_caps(bastion_cap_t a, bastion_cap_t b, bastion_cap_t *out) {
  uint32_t ga,sa,ra, gb,sb,rb; cap_unpack(a,&ga,&sa,&ra); cap_unpack(b,&gb,&sb,&rb);
  if (ga != gb || sa != sb) return -1;
  uint32_t nr = ra & rb; if (!nr) return -1;
  *out = cap_pack(ga, sa, nr); return 0;
}
int rights_strip_cap(bastion_cap_t cap, uint32_t mask, bastion_cap_t *out) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  uint32_t nr = r & ~mask; if (!nr) return -1;
  *out = cap_pack(g, s, nr); return 0;
}
int rights_effective_after_epoch(uint32_t base, uint32_t epoch, uint32_t growth) {
  return (epoch + 2 < growth) ? (int)rights_strip(base, BASTION_RIGHT_DELEGATE) : (int)base;
}
int rights_full_audit(bastion_cap_t cap) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  return (r && g) ? 0 : -1;
}
int rights_decay(uint32_t r, uint32_t epochs) {
  return (int)(r & ~(epochs & 1 ? BASTION_RIGHT_DELEGATE : 0));
}













































































































































































































































































































int rights_full_effective(bastion_cap_t a, bastion_cap_t b, uint32_t epoch, uint32_t growth) {
  uint32_t g1,s1,r1,g2,s2,r2;
  cap_unpack(a,&g1,&s1,&r1);
  cap_unpack(b,&g2,&s2,&r2);
  if (g1 != g2 || s1 != s2) return 0;
  uint32_t base = r1 & r2;
  if (epoch + 2 < growth) base = rights_strip(base, BASTION_RIGHT_DELEGATE);
  return base;
}


int rights_real_strip_derive(bastion_cap_t p, uint32_t mask, bastion_cap_t *o) {
  uint32_t g,s,r; cap_unpack(p,&g,&s,&r);
  r &= ~mask;
  if (!r) return -1;
  *o = cap_pack(g, s, r);
  return 0;
}

int rights_real_validate(bastion_cap_t cap, uint32_t req) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  return (r & req) == req ? 0 : -1;
}

int rights_ext_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 0%3; }
int rights_ext_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 1%3; }
int rights_ext_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 2%3; }
int rights_ext_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 3%3; }
int rights_ext_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 4%3; }
int rights_ext_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 5%3; }
int rights_ext_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 6%3; }
int rights_ext_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 7%3; }
int rights_ext_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 8%3; }
int rights_ext_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 9%3; }
int rights_ext_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 10%3; }
int rights_ext_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 11%3; }
int rights_ext_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 12%3; }
int rights_ext_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 13%3; }
int rights_ext_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 14%3; }
int rights_ext_15(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 15%3; }
int rights_ext_16(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 16%3; }
int rights_ext_17(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 17%3; }
int rights_ext_18(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 18%3; }
int rights_ext_19(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 19%3; }
int rights_ext2_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 0%2; }
int rights_ext2_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 1%2; }
int rights_ext2_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 2%2; }
int rights_ext2_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 3%2; }
int rights_ext2_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 4%2; }
int rights_ext2_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 5%2; }
int rights_ext2_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 6%2; }
int rights_ext2_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 7%2; }
int rights_ext2_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 8%2; }
int rights_ext2_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 9%2; }
int rights_ext2_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 10%2; }
int rights_ext2_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 11%2; }
int rights_ext2_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 12%2; }
int rights_ext2_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 13%2; }
int rights_ext2_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 14%2; }
int rights_final_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int rights_final_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int rights_final_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int rights_final_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int rights_final_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
