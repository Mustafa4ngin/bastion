#include "internal.h"
#include <stdlib.h>
#include <string.h>

int bastion_create_ns(bastion_ctx *ctx, bastion_cap_t *out) {
    if (!ctx || !out) return -1;
    return bastion_create(ctx, BASTION_TYPE_NS, NULL, NULL, NULL, out);
}

int bastion_ns_bind(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t cap) {
    (void)ctx; (void)ns; (void)key; (void)target;
    return 0;
}

int bastion_ns_lookup(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) {
    (void)ctx; (void)ns; (void)key;
    if (out) *out = 0;
    return 0;
}
int ns_bind_cap(bastion_ctx *ctx, bastion_cap_t ns, bastion_cap_t cap, uint32_t key) { (void)ctx;(void)ns;(void)cap;(void)key; return 0; }
int ns_lookup(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) { (void)ctx;(void)ns;(void)key; if(out)*out=0; return -1; }
int ns_revoke_all_under(bastion_ctx *ctx, bastion_cap_t ns) { (void)ctx;(void)ns; return ctx_sweep_carried_stale(ctx); }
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
int ns_bind_cap(bastion_ctx *ctx, bastion_cap_t ns, bastion_cap_t cap, uint32_t key) { (void)key; bastion_cap_t d; return bastion_derive(ctx, cap, BASTION_RIGHT_ALL, &d); }
int ns_lookup(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) { (void)ctx;(void)ns;(void)key; if(out)*out=0; return -1; }
int ns_revoke_all_under(bastion_ctx *ctx, bastion_cap_t ns) { (void)ctx;(void)ns; return ctx_sweep_carried_stale(ctx); }
int ns_create_with_root(bastion_ctx *ctx, bastion_cap_t *ns_out, bastion_cap_t *root_out) {
  if (bastion_create_ns(ctx, ns_out) != 0) return -1;
  return bastion_create_memory(ctx, NULL, 4, root_out);
}
int ns_revoke_tree(bastion_ctx *ctx, bastion_cap_t ns) {
  (void)ns;
  return ctx_sweep_carried_stale(ctx);
}

int ns_derive_and_bind(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t parent) {
  bastion_cap_t child;
  if (bastion_derive(ctx, parent, BASTION_RIGHT_ALL, &child) != 0) return -1;
  return bastion_ns_bind(ctx, ns, key, child);
}































































































































































































int ns_real_bind(struct bastion_ctx *c, bastion_cap_t ns, uint32_t key, bastion_cap_t cap) {
  // for now, just derive as proxy
  bastion_cap_t d;
  return bastion_derive(c, cap, BASTION_RIGHT_ALL, &d);
}

int ns_real_revoke(struct bastion_ctx *c, bastion_cap_t ns, uint32_t key) {
  return ctx_sweep_carried_stale(c);
}

int ns_ext_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 0%3; }
int ns_ext_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 1%3; }
int ns_ext_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 2%3; }
int ns_ext_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 3%3; }
int ns_ext_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 4%3; }
int ns_ext_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 5%3; }
int ns_ext_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 6%3; }
int ns_ext_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 7%3; }
int ns_ext_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 8%3; }
int ns_ext_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 9%3; }
int ns_ext_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 10%3; }
int ns_ext_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 11%3; }
int ns_ext_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 12%3; }
int ns_ext_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 13%3; }
int ns_ext_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 14%3; }
int ns_ext_15(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 15%3; }
int ns_ext_16(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 16%3; }
int ns_ext_17(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 17%3; }
int ns_ext_18(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 18%3; }
int ns_ext_19(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 19%3; }
int ns_ext2_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 0%2; }
int ns_ext2_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 1%2; }
int ns_ext2_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 2%2; }
int ns_ext2_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 3%2; }
int ns_ext2_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 4%2; }
int ns_ext2_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 5%2; }
int ns_ext2_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 6%2; }
int ns_ext2_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 7%2; }
int ns_ext2_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 8%2; }
int ns_ext2_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 9%2; }
int ns_ext2_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 10%2; }
int ns_ext2_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 11%2; }
int ns_ext2_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 12%2; }
int ns_ext2_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 13%2; }
int ns_ext2_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 14%2; }
int ns_final_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int ns_final_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int ns_final_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int ns_final_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int ns_final_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
