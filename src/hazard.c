#include "internal.h"
#include <string.h>

void hazard_acquire(bastion_ctx *ctx, bastion_cap_t cap) {
  if (!ctx) return;
  for (int i=0; i<64; i++) {
    if (!ctx->hazard_active[i]) {
      ctx->hazards[i] = cap;
      ctx->hazard_epochs[i] = ctx->table_epoch;
      ctx->hazard_active[i] = 1;
      ctx->hazard_cnt++;
      return;
    }
  }
}

void hazard_release(bastion_ctx *ctx, bastion_cap_t cap) {
  if (!ctx) return;
  for (int i=0; i<64; i++) {
    if (ctx->hazard_active[i] && ctx->hazards[i] == cap) {
      ctx->hazard_active[i] = 0;
      ctx->hazard_cnt--;
      return;
    }
  }
}

int hazard_full_scan(bastion_ctx *ctx) {
  if (!ctx) return 0;
  int active = 0;
  for (int i=0; i<64; i++) if (ctx->hazard_active[i]) active++;
  return active;
}

int hazard_revalidate_after_growth(bastion_ctx *ctx) {
  if (!ctx) return 0;
  return ctx_full_revalidate_carried(ctx);
}

int hazard_retire_stale(struct bastion_ctx *ctx) {
  if (!ctx) return 0;
  int retired = 0;
  for (int i=0; i<64; i++) {
    if (ctx->hazard_active[i] && ctx->hazard_epochs[i] + 4 < ctx->table_epoch) {
      ctx->hazard_active[i] = 0;
      retired++;
    }
  }
  if (ctx->hazard_cnt > 0) ctx->hazard_cnt -= retired;
  return retired;
}
