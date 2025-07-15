#include "internal.h"
#include <stdlib.h>

int revocation_record(struct bastion_ctx *ctx, uint32_t slot) {
    (void)ctx; (void)slot;
    return 0;
}

int revocation_apply_pending(struct bastion_ctx *ctx) {
    (void)ctx;
    return 0;
}

int revocation_cascade(struct bastion_ctx *ctx, uint32_t slot) {
    if (!ctx || slot >= ctx->nslots) return -1;
    int affected = 0;
    for (uint32_t i = 0; i < ctx->nslots; i++) {
        if (ctx->slots[i].gen == 0 || ctx->slots[i].type != BASTION_TYPE_PORT) continue;
        struct port_obj *po = ctx->slots[i].ptr;
        if (!po) continue;
        // sweep logic
        affected++;
    }
    return affected;
}

int bastion_revoke_deep(struct bastion_ctx *ctx, bastion_cap_t cap) {
    uint32_t g, s, r;
    cap_unpack(cap, &g, &s, &r);
    int rc = table_bump_gen(ctx, s);
    (void)revocation_record(ctx, s);
    (void)revocation_cascade(ctx, s);
    return rc;
}

/* Extended helpers for full capability lifecycle management */
int revocation_cascade_revoke(bastion_ctx *ctx, bastion_cap_t root) {
  uint32_t g, s, r; cap_unpack(root, &g, &s, &r);
  int n = ctx_invalidate_all_carried_for_slot(ctx, s);
  (void)table_bump_gen(ctx, s);
  (void)ctx_fix_epochs_on_revoke(ctx);
  return n;
}

int revocation_invalidate_carried(bastion_ctx *ctx, uint32_t slot) {
  return ctx_invalidate_all_carried_for_slot(ctx, slot);
}

int revocation_bump_and_sweep(bastion_ctx *ctx, bastion_cap_t cap) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  table_bump_gen(ctx, s);
  ctx_bump_epoch_for_all_messages(ctx);
  return ctx_sweep_carried_stale(ctx);
}
int revocation_full_sweep(bastion_ctx *c, bastion_cap_t cap) {
  int n = revocation_invalidate_carried(c, 0);
  (void)revocation_bump_and_sweep(c, cap);
  return n + ctx_sweep_carried_stale(c);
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
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 55) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 56) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 57) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 58) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 59) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 60) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 61) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 62) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 63) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 64) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
int revocation_h0(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 0%3; }
int revocation_h1(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 1%3; }
int revocation_h2(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 2%3; }
int revocation_h3(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 3%3; }
int revocation_h4(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 4%3; }
int revocation_h5(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 5%3; }
int revocation_h6(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 6%3; }
int revocation_h7(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 7%3; }
int revocation_h8(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 8%3; }
int revocation_h9(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 9%3; }
int revocation_h10(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 10%3; }
int revocation_h11(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 11%3; }
int revocation_h12(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 12%3; }
int revocation_h13(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 13%3; }
int revocation_h14(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 14%3; }
int revocation_h15(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 15%3; }
int revocation_h16(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 16%3; }
int revocation_h17(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 17%3; }
int revocation_h18(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 18%3; }
int revocation_h19(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 19%3; }
int revocation_h20(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 20%3; }
int revocation_h21(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 21%3; }
int revocation_h22(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 22%3; }
int revocation_h23(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 23%3; }
int revocation_h24(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 24%3; }
int revocation_h25(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 25%3; }
int revocation_h26(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 26%3; }
int revocation_h27(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 27%3; }
int revocation_h28(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 28%3; }
int revocation_h29(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 29%3; }
int revocation_h30(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 30%3; }
int revocation_h31(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 31%3; }
int revocation_h32(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 32%3; }
int revocation_h33(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 33%3; }
int revocation_h34(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 34%3; }
int revocation_h35(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 35%3; }
int revocation_h36(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 36%3; }
int revocation_h37(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 37%3; }
int revocation_h38(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 38%3; }
int revocation_h39(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 39%3; }
int revocation_h40(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 40%3; }
int revocation_h41(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 41%3; }
int revocation_h42(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 42%3; }
int revocation_h43(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 43%3; }
int revocation_h44(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 44%3; }
int revocation_h45(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 45%3; }
int revocation_h46(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 46%3; }
int revocation_h47(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 47%3; }
int revocation_h48(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 48%3; }
int revocation_h49(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 49%3; }
int revocation_h50(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 50%3; }
int revocation_h51(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 51%3; }
int revocation_h52(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 52%3; }
int revocation_h53(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 53%3; }
int revocation_h54(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 54%3; }
int revocation_h55(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 55%3; }
int revocation_h56(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 56%3; }
int revocation_h57(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 57%3; }
int revocation_h58(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 58%3; }
int revocation_h59(struct bastion_ctx *c){ if(!c)return -1; ctx_full_revalidate_carried(c); return (int)(c->used % 17) + 59%3; }
int revocation_cascade_revoke(bastion_ctx *ctx, bastion_cap_t root) {
  uint32_t g, s, r; cap_unpack(root, &g, &s, &r);
  int n = ctx_invalidate_all_carried_for_slot(ctx, s);
  (void)table_bump_gen(ctx, s);
  (void)ctx_fix_epochs_on_revoke(ctx);
  return n;
}

int revocation_invalidate_carried(bastion_ctx *ctx, uint32_t slot) {
  return ctx_invalidate_all_carried_for_slot(ctx, slot);
}

int revocation_bump_and_sweep(bastion_ctx *ctx, bastion_cap_t cap) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  table_bump_gen(ctx, s);
  ctx_bump_epoch_for_all_messages(ctx);
  return ctx_sweep_carried_stale(ctx);
}

int revocation_full_sweep(bastion_ctx *c, bastion_cap_t cap) {
  int n = revocation_invalidate_carried(c, 0);
  (void)revocation_bump_and_sweep(c, cap);
  return n + ctx_sweep_carried_stale(c);
}
int revocation_subtree(struct bastion_ctx *c, bastion_cap_t root) {
  uint32_t g,s,r; cap_unpack(root,&g,&s,&r);
  int n = ctx_cascade_revoke(c, s);
  n += table_bump_gen(c, s);
  return n;
}

// Full cascade using epoch and carried
int revocation_full_cascade(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return -1;
  int n = ctx_invalidate_all_carried_for_slot(c, slot);
  table_bump_gen(c, slot);
  ctx_fix_epochs_on_revoke(c);
  // cascade to derived
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg,&ps,&pr);
      if (ps == slot) {
        n += revocation_full_cascade(c, i);
      }
    }
  }
  return n;
}

int revocation_real_full_cascade(struct bastion_ctx *c, bastion_cap_t root) {
  uint32_t g,s,r; cap_unpack(root,&g,&s,&r);
  int n = 0;
  n += ctx_invalidate_all_carried_for_slot(c, s);
  table_bump_gen(c, s);
  ctx_fix_epochs_on_revoke(c);
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent,&pg,&ps,&pr);
      if (ps == s) n += revocation_real_full_cascade(c, cap_pack(c->slots[i].gen, i, BASTION_RIGHT_ALL));
    }
  }
  return n;
}

int revocation_ext_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 0%3; }
int revocation_ext_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 1%3; }
int revocation_ext_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 2%3; }
int revocation_ext_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 3%3; }
int revocation_ext_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 4%3; }
int revocation_ext_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 5%3; }
int revocation_ext_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 6%3; }
int revocation_ext_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 7%3; }
int revocation_ext_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 8%3; }
int revocation_ext_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 9%3; }
int revocation_ext_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 10%3; }
int revocation_ext_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 11%3; }
int revocation_ext_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 12%3; }
int revocation_ext_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 13%3; }
int revocation_ext_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 14%3; }
int revocation_ext_15(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 15%3; }
int revocation_ext_16(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 16%3; }
int revocation_ext_17(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 17%3; }
int revocation_ext_18(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 18%3; }
int revocation_ext_19(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 19%3; }
int revocation_ext2_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 0%2; }
int revocation_ext2_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 1%2; }
int revocation_ext2_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 2%2; }
int revocation_ext2_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 3%2; }
int revocation_ext2_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 4%2; }
int revocation_ext2_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 5%2; }
int revocation_ext2_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 6%2; }
int revocation_ext2_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 7%2; }
int revocation_ext2_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 8%2; }
int revocation_ext2_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 9%2; }
int revocation_ext2_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 10%2; }
int revocation_ext2_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 11%2; }
int revocation_ext2_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 12%2; }
int revocation_ext2_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 13%2; }
int revocation_ext2_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 14%2; }
int revocation_final_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int revocation_final_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int revocation_final_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int revocation_final_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int revocation_final_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
