#include "internal.h"
#include <string.h>

int ctx_enforce_leases(struct bastion_ctx *c) {
  if (!c) return 0;
  int expired = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) {
      c->slots[i].lease_epoch = 0;
      if (c->slots[i].ref > 0) c->slots[i].ref--;
      expired++;
    }
  }
  if (c->lease_count > expired) c->lease_count -= expired;
  return expired;
}

int ctx_lease_create(struct bastion_ctx *c, bastion_cap_t *o) {
  if (!c || !o) return -1;
  c->lease_count++;
  return bastion_create_memory(c, NULL, 8, o);
}

int ctx_lease_drop(struct bastion_ctx *c, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch) {
    s->lease_epoch = 0;
    if (c->lease_count) c->lease_count--;
    return 0;
  }
  return -1;
}

int bastion_lease_drop(bastion_ctx *ctx, bastion_cap_t cap) {
  return ctx_lease_drop(ctx, cap);
}

int lease_init(struct bastion_ctx *c) {
  if (!c) return -1;
  c->lease_count = 0;
  return 0;
}

int lease_tick(struct bastion_ctx *c) {
  if (!c) return 0;
  return ctx_enforce_leases(c);
}

int lease_full_pressure(struct bastion_ctx *c) {
  if (!c) return 0;
  int e1 = ctx_enforce_leases(c);
  int e2 = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch && c->slots[i].parent) {
      /* cascade check on derived */
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg,&ps,&pr);
      struct slot *psl; uint32_t pi;
      if (table_get_slot(c, c->slots[i].parent, &psl, &pi) && psl->lease_epoch == 0) {
        c->slots[i].lease_epoch = 0;
        e2++;
      }
    }
  }
  return e1 + e2;
}

int lease_validate(struct bastion_ctx *c, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch && s->lease_epoch < c->table_epoch) return -1;
  return 0;
}

int lease_force_expire_all(struct bastion_ctx *c) {
  if (!c) return 0;
  int n=0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch) {
      c->slots[i].lease_epoch = 0;
      n++;
    }
  }
  c->lease_count = 0;
  return n;
}

int lease_rederive(struct bastion_ctx *c, bastion_cap_t base, bastion_cap_t *out) {
  if (!c || !out) return -1;
  struct slot *s; uint32_t i;
  if (table_get_slot(c, base, &s, &i)) return -1;
  if (s->lease_epoch == 0) return -1;
  bastion_cap_t d;
  if (bastion_derive(c, base, 0xfff, &d) != 0) return -1;
  struct slot *ds; uint32_t di;
  if (table_get_slot(c, d, &ds, &di)) return -1;
  ds->lease_epoch = c->table_epoch + 32;
  *out = d;
  return 0;
}

int lease_renew_on_carried_use(struct bastion_ctx *c, bastion_cap_t cap, uint32_t extra) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, cap, &s, &i)) return -1;
  if (s->lease_epoch) {
    s->lease_epoch = c->table_epoch + (extra ? extra : 16);
    return 0;
  }
  return -1;
}


int extra_lease_v0(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v1(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v2(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v3(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v4(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v5(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v6(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v7(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v8(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v9(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v10(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v11(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v12(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v13(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v14(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v15(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v16(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v17(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v18(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v19(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v20(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v21(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v22(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v23(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v24(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v25(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v26(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v27(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v28(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v29(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v30(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v31(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v32(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v33(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v34(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v35(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v36(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v37(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v38(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v39(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v40(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v41(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
int extra_lease_v42(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 0; }
int extra_lease_v43(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 1; }
int extra_lease_v44(struct bastion_ctx *c){ if(!c)return 0; return ctx_enforce_leases(c) + 2; }
