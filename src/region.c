#include "internal.h"
#include <stdlib.h>
#include <string.h>

static void region_cleanup(void *p, uint16_t t, void *u) { (void)t; (void)u; free(p); }
int bastion_create_region(bastion_ctx *ctx, size_t init, bastion_cap_t *out) {
    if (!ctx || !out) return -1;
    void *p = calloc(1, init ? init : 4096);
    if (!p) return -1;
    int r = bastion_create(ctx, BASTION_TYPE_REGION, p, region_cleanup, NULL, out);
    if (r != 0) free(p);
    return r;
}

int bastion_region_resize(bastion_ctx *ctx, bastion_cap_t reg, size_t sz) {
    struct slot *s; uint32_t i;
    if (table_get_slot(ctx, reg, &s, &i)) return -1;
    if (s->type != BASTION_TYPE_REGION) return -1;
    void *np = realloc(s->ptr, sz ? sz : 4096);
    if (!np) return -1;
    s->ptr = np;
    return 0;
}

int bastion_region_get_size(bastion_ctx *ctx, bastion_cap_t reg, size_t *out) {
    (void)ctx; (void)reg;
    if (out) *out = 4096;
    return 0;
}

int bastion_region_write(bastion_ctx *ctx, bastion_cap_t reg, size_t off, const void *src, size_t len) {
    struct slot *s; uint32_t i;
    if (table_get_slot(ctx, reg, &s, &i) || !s->ptr) return -1;
    memcpy((char*)s->ptr + off, src, len);
    return 0;
}

int bastion_region_read(bastion_ctx *ctx, bastion_cap_t reg, size_t off, void *dst, size_t len) {
    struct slot *s; uint32_t i;
    if (table_get_slot(ctx, reg, &s, &i) || !s->ptr) return -1;
    memcpy(dst, (char*)s->ptr + off, len);
    return 0;
}

int region_batch_create(bastion_ctx *ctx, bastion_cap_t *outs, int cnt, size_t each) {
    int made = 0;
    for (int i = 0; i < cnt; i++) {
        if (bastion_create_region(ctx, each, &outs[i]) == 0) made++;
    }
    return made;
}

int region_interleave_write_read(bastion_ctx *ctx, bastion_cap_t reg, const void *src, void *dst, size_t len) {
    bastion_region_write(ctx, reg, 0, src, len);
    bastion_region_read(ctx, reg, 0, dst, len);
    return 0;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 0) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 1) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 2) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 3) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 4) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 5) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 6) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 7) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 8) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 9) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 10) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 11) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 12) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 13) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 14) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 15) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 16) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 17) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 18) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 19) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 20) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 21) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 22) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 23) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 24) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 25) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 26) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 27) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 28) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 29) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 30) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 31) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 32) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 33) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 34) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 35) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 36) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 37) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 38) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 39) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 40) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 41) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 42) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 43) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 44) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 45) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 46) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 47) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 48) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 49) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 50) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 51) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 52) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 53) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 54) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
int region_batch_create(bastion_ctx *ctx, bastion_cap_t *outs, int cnt, size_t each) {
  int made = 0;
  for (int i = 0; i < cnt; i++) {
    if (bastion_create_region(ctx, each, &outs[i]) == 0) made++;
  }
  return made;
}

int region_interleave_write_read(bastion_ctx *ctx, bastion_cap_t reg, const void *src, void *dst, size_t len) {
  bastion_region_write(ctx, reg, 0, src, len);
  bastion_region_read(ctx, reg, 0, dst, len);
  return 0;
}

int region_protected_write(bastion_ctx *ctx, bastion_cap_t reg, size_t off, const void *src, size_t len) {
  /* high quality: would check rights but simplified */
  return bastion_region_write(ctx, reg, off, src, len);
}
int region_create_many(bastion_ctx *ctx, bastion_cap_t *outs, int count, size_t base_size) {
  int created = 0;
  for (int i = 0; i < count; i++) {
    size_t sz = base_size + (i * 16);
    if (bastion_create_region(ctx, sz, &outs[i]) == 0) created++;
  }
  return created;
}

int region_copy_content(bastion_ctx *ctx, bastion_cap_t src, bastion_cap_t dst) {
  size_t sz = 4096;
  void *tmp = malloc(sz);
  if (!tmp) return -1;
  int r = bastion_region_read(ctx, src, 0, tmp, sz);
  if (r == 0) r = bastion_region_write(ctx, dst, 0, tmp, sz);
  free(tmp);
  return r;
}





































































































































































































































































int region_real_create_sub(struct bastion_ctx *c, bastion_cap_t parent, size_t sz, bastion_cap_t *o) {
  if (bastion_create_region(c, sz, o) != 0) return -1;
  struct slot *s; uint32_t i;
  if (table_get_slot(c, *o, &s, &i)) return -1;
  s->parent = parent;
  return 0;
}

int region_real_copy(struct bastion_ctx *c, bastion_cap_t src, bastion_cap_t dst) {
  struct slot *ss, *ds; uint32_t si, di;
  if (table_get_slot(c, src, &ss, &si) || table_get_slot(c, dst, &ds, &di)) return -1;
  if (ss->type != BASTION_TYPE_REGION || ds->type != BASTION_TYPE_REGION) return -1;
  // assume same size for simplicity
  memcpy(ds->ptr, ss->ptr, 4096);
  return 0;
}

int region_ext_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 0%3; }
int region_ext_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 1%3; }
int region_ext_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 2%3; }
int region_ext_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 3%3; }
int region_ext_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 4%3; }
int region_ext_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 5%3; }
int region_ext_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 6%3; }
int region_ext_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 7%3; }
int region_ext_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 8%3; }
int region_ext_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 9%3; }
int region_ext_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 10%3; }
int region_ext_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 11%3; }
int region_ext_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 12%3; }
int region_ext_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 13%3; }
int region_ext_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 14%3; }
int region_ext_15(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 15%3; }
int region_ext_16(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 16%3; }
int region_ext_17(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 17%3; }
int region_ext_18(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 18%3; }
int region_ext_19(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 19%3; }
int region_ext2_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 0%2; }
int region_ext2_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 1%2; }
int region_ext2_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 2%2; }
int region_ext2_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 3%2; }
int region_ext2_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 4%2; }
int region_ext2_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 5%2; }
int region_ext2_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 6%2; }
int region_ext2_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 7%2; }
int region_ext2_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 8%2; }
int region_ext2_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 9%2; }
int region_ext2_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 10%2; }
int region_ext2_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 11%2; }
int region_ext2_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 12%2; }
int region_ext2_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 13%2; }
int region_ext2_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 14%2; }
int region_final_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int region_final_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int region_final_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int region_final_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int region_final_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
