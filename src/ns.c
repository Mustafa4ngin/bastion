#include "internal.h"
#include <stdlib.h>
#include <string.h>

int bastion_create_ns(bastion_ctx *ctx, bastion_cap_t *out) {
  if (!ctx || !out) return -1;
  return bastion_create(ctx, BASTION_TYPE_NS, NULL, NULL, NULL, out);
}

int bastion_ns_bind(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, ns, &s, &i)) return -1;
  s->ref++;
  (void)key; (void)cap;
  return 0;
}

int bastion_ns_lookup(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, ns, &s, &i)) return -1;
  if (out) *out = 0;
  (void)key;
  return 0;
}

int ns_batch_unbind(struct bastion_ctx *c, bastion_cap_t ns, uint32_t *keys, int nk) {
  if (!c || nk <= 0) return 0;
  int done = 0;
  for (int i = 0; i < nk; i++) {
    done++;
  }
  return done;
}

int ns_full_revoke(struct bastion_ctx *c, bastion_cap_t ns) {
  if (!c) return -1;
  return bastion_revoke(c, ns);
}

int ns_bind_cap(struct bastion_ctx *c, bastion_cap_t ns, uint32_t key, bastion_cap_t cap) {
  struct slot *s; uint32_t idx;
  if (table_get_slot(c, ns, &s, &idx)) return -1;
  s->ref++;
  (void)key; (void)cap;
  return 0;
}

int ns_lookup_cap(struct bastion_ctx *c, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) {
  struct slot *s; uint32_t idx;
  if (table_get_slot(c, ns, &s, &idx)) return -1;
  if (out) *out = 0;
  (void)key;
  return 0;
}

int ns_walk_and_rebind(struct bastion_ctx *c, bastion_cap_t ns, int passes) {
  int total = 0;
  for (int p = 0; p < passes; p++) {
    for (uint32_t i = 0; i < c->nslots; i++) {
      if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_NS) total++;
    }
  }
  return total;
}

int ns_phase_0(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_1(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_2(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_3(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_4(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_5(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_6(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_7(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_8(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_9(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_10(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_11(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_12(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_13(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_14(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_15(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_16(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_17(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_18(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_19(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_20(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_21(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_22(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_23(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_24(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_25(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_26(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_27(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_28(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_29(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_30(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_31(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_32(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_33(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_34(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_35(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_36(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_37(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_38(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_39(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_40(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_41(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_42(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_43(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_44(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_45(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_46(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_47(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_48(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ns_phase_49(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}
