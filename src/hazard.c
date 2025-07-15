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

int hazard_full_retire(struct bastion_ctx *c) {
  if (!c) return 0;
  int retired = 0;
  for (int i=0; i<64; i++) {
    if (c->hazard_active[i] && c->hazard_epochs[i] + 10 < c->table_epoch) {
      c->hazard_active[i] = 0;
      retired++;
    }
  }
  c->hazard_cnt -= retired;
  if (c->hazard_cnt < 0) c->hazard_cnt = 0;
  return retired;
}

int hazard_acquire_for_slot(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots || !c->slots[slot].gen) return -1;
  bastion_cap_t cap = cap_pack(c->slots[slot].gen, slot, 0xfff);
  hazard_acquire(c, cap);
  return 0;
}

int hazard_release_for_slot(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return -1;
  bastion_cap_t cap = cap_pack(c->slots[slot].gen, slot, 0xfff);
  hazard_release(c, cap);
  return 0;
}

int hazard_check_all_live(struct bastion_ctx *c) {
  if (!c) return 0;
  int bad = 0;
  for (int i=0; i<64; i++) {
    if (!c->hazard_active[i]) continue;
    uint32_t g,s,r; cap_unpack(c->hazards[i], &g,&s,&r);
    if (s >= c->nslots || c->slots[s].gen != g) bad++;
  }
  return bad;
}

int hazard_migrate_on_reindex(struct bastion_ctx *c, uint32_t *map, uint32_t n) {
  if (!c || !map) return 0;
  int migrated = 0;
  for (int i=0; i<64; i++) {
    if (!c->hazard_active[i]) continue;
    uint32_t g,s,r; cap_unpack(c->hazards[i], &g,&s,&r);
    if (s < n && map[s] != ~0U) {
      uint32_t news = map[s];
      c->hazards[i] = cap_pack(g, news, r);
      migrated++;
    }
  }
  return migrated;
}


int extra_hazard_v0(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v1(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v2(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v3(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v4(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v5(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v6(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v7(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v8(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v9(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v10(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v11(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v12(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v13(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v14(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v15(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v16(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v17(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v18(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v19(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v20(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v21(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v22(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v23(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v24(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v25(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v26(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v27(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v28(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v29(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v30(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v31(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v32(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v33(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v34(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v35(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v36(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v37(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v38(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v39(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v40(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v41(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v42(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v43(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v44(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v45(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v46(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v47(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
int extra_hazard_v48(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 0; }
int extra_hazard_v49(struct bastion_ctx *c){ if(!c)return 0; return hazard_full_scan(c) + 1; }
