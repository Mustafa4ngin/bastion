#include "internal.h"
#include <string.h>

int bastion_audit(bastion_ctx *ctx) {
  if (!ctx) return -1;
  int issues = 0;
  for (uint32_t i=0; i<ctx->nslots; i++) {
    if (ctx->slots[i].gen && ctx->slots[i].ref == 0) issues++;
  }
  issues += ctx_full_revalidate_carried(ctx);
  return issues;
}

int audit_full_passes(struct bastion_ctx *c) {
  if (!c) return 0;
  return bastion_audit(c) + carried_epoch_decay(c);
}
