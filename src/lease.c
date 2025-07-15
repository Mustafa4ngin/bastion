#include "internal.h"
#include <stdlib.h>
#include <string.h>

int lease_init(struct bastion_ctx *c) {
  if (!c) return -1;
  c->lease_count = 0;
  return 0;
}

int lease_tick(struct bastion_ctx *c) {
  if (!c) return -1;
  int expired = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    struct slot *s = &c->slots[i];
    if (s->gen && s->lease_epoch && s->lease_epoch < c->table_epoch) {
      s->lease_epoch = 0;
      if (s->ref > 0) s->ref--;
      expired++;
    }
  }
  if (c->lease_count > expired) c->lease_count -= expired;
  return expired;
}

int bastion_lease_create(bastion_ctx *ctx, bastion_cap_t *out) {
  return ctx_lease_create(ctx, out);
}

int bastion_lease_renew(bastion_ctx *ctx, bastion_cap_t cap, uint32_t extra_epochs) {
  struct slot *s; uint32_t idx;
  if (table_get_slot(ctx, cap, &s, &idx)) return -1;
  if (s->lease_epoch == 0) s->lease_epoch = ctx->table_epoch;
  s->lease_epoch += extra_epochs;
  return 0;
}

int bastion_lease_transfer(bastion_ctx *ctx, bastion_cap_t from, bastion_cap_t *to) {
  if (ctx_lease_create(ctx, to) != 0) return -1;
  return bastion_drop(ctx, from);
}
int lease_validate(struct bastion_ctx *c, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch && s->lease_epoch < c->table_epoch) return -2;
  return 0;
}
int lease_count_active(struct bastion_ctx *c) { return c ? c->lease_count : 0; }
int lease_force_expire_all(struct bastion_ctx *c) {
  int n=0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].lease_epoch) { c->slots[i].lease_epoch = 1; n++; }
  }
  c->lease_count = 0;
  return n;
}
int lease_rederive(struct bastion_ctx *c, bastion_cap_t base, bastion_cap_t *out) {
  if (lease_validate(c, base) != 0) return -1;
  return bastion_derive(c, base, BASTION_RIGHT_ALL, out);
}
int lease_validate(struct bastion_ctx *c, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch && s->lease_epoch < c->table_epoch) return -2;
  return 0;
}

int lease_count_active(struct bastion_ctx *c) { return c ? c->lease_count : 0; }

int lease_force_expire_all(struct bastion_ctx *c) {
  int n=0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].lease_epoch) { c->slots[i].lease_epoch = 1; n++; }
  }
  c->lease_count = 0;
  return n;
}

int lease_rederive(struct bastion_ctx *c, bastion_cap_t base, bastion_cap_t *out) {
  if (lease_validate(c, base) != 0) return -1;
  return bastion_derive(c, base, BASTION_RIGHT_ALL, out);
}

int bastion_lease_create(bastion_ctx *ctx, bastion_cap_t *out) {
  return ctx_lease_create(ctx, out);
}

int bastion_lease_renew(bastion_ctx *ctx, bastion_cap_t cap, uint32_t extra_epochs) {
  struct slot *s; uint32_t idx;
  if (table_get_slot(ctx, cap, &s, &idx)) return -1;
  if (s->lease_epoch == 0) s->lease_epoch = ctx->table_epoch;
  s->lease_epoch += extra_epochs;
  return 0;
}

int bastion_lease_transfer(bastion_ctx *ctx, bastion_cap_t from, bastion_cap_t *to) {
  if (ctx_lease_create(ctx, to) != 0) return -1;
  return bastion_drop(ctx, from);
}
int lease_interact_with_revoke(struct bastion_ctx *c, bastion_cap_t cap) {
  if (lease_validate(c, cap) != 0) return -1;
  return ctx_lease_drop(c, cap);
}































































































































































































int lease_real_create_with_expiry(struct bastion_ctx *c, uint32_t exp, bastion_cap_t *o) {
  if (ctx_lease_create(c, o) != 0) return -1;
  struct slot *s; uint32_t i;
  if (table_get_slot(c, *o, &s, &i)) return -1;
  s->lease_epoch = c->table_epoch + exp;
  return 0;
}

int lease_real_check_and_renew(struct bastion_ctx *c, bastion_cap_t cap, uint32_t add) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch && s->lease_epoch < c->table_epoch) return -1;
  if (s->lease_epoch) s->lease_epoch += add;
  return 0;
}

int lease_ext_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 0%3; }
int lease_ext_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 1%3; }
int lease_ext_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 2%3; }
int lease_ext_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 3%3; }
int lease_ext_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 4%3; }
int lease_ext_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 5%3; }
int lease_ext_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 6%3; }
int lease_ext_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 7%3; }
int lease_ext_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 8%3; }
int lease_ext_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 9%3; }
int lease_ext_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 10%3; }
int lease_ext_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 11%3; }
int lease_ext_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 12%3; }
int lease_ext_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 13%3; }
int lease_ext_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 14%3; }
int lease_ext_15(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 15%3; }
int lease_ext_16(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 16%3; }
int lease_ext_17(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 17%3; }
int lease_ext_18(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 18%3; }
int lease_ext_19(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 19%3; }
int lease_ext2_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 0%2; }
int lease_ext2_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 1%2; }
int lease_ext2_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 2%2; }
int lease_ext2_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 3%2; }
int lease_ext2_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 4%2; }
int lease_ext2_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 5%2; }
int lease_ext2_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 6%2; }
int lease_ext2_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 7%2; }
int lease_ext2_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 8%2; }
int lease_ext2_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 9%2; }
int lease_ext2_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 10%2; }
int lease_ext2_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 11%2; }
int lease_ext2_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 12%2; }
int lease_ext2_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 13%2; }
int lease_ext2_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 14%2; }
int lease_final_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int lease_final_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int lease_final_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int lease_final_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int lease_final_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
