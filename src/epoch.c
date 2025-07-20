#include "internal.h"
#include <string.h>

int epoch_bump(struct bastion_ctx *ctx) {
  if (!ctx) return -1;
  ctx->table_epoch++;
  return 0;
}

int epoch_decay_carried(struct bastion_ctx *ctx) {
  if (!ctx) return 0;
  int d = 0;
  for (uint32_t i=0; i<ctx->nslots; i++) {
    if (ctx->slots[i].gen && ctx->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = ctx->slots[i].ptr;
      if (po) {
        size_t pos = po->head;
        for (size_t k=0; k<po->count; k++) {
          if (po->ring[pos].epoch_when_queued + 8 < ctx->table_epoch) {
            po->ring[pos].dlen = 0;
            po->ring[pos].ncap = 0;
            d++;
          }
          pos = (pos+1) % po->limit;
        }
      }
    }
  }
  return d;
}

uint32_t epoch_delta(struct bastion_ctx *ctx) {
  return ctx ? ctx->table_epoch : 0;
}

int epoch_revalidate_if_stale(struct bastion_ctx *ctx) {
  if (!ctx) return 0;
  if (ctx->growths_since_last_revalidate > 2) {
    return ctx_full_revalidate_carried(ctx);
  }
  return 0;
}

int ctx_fix_epochs_on_revoke(struct bastion_ctx *c) { 
  if(c) c->table_epoch++; 
  return 0; 
}

void ctx_bump_epoch_for_all_messages(struct bastion_ctx *c) {
  if (!c) return;
  c->table_epoch++;
}

int epoch_full_bump_and_revalidate(struct bastion_ctx *c) {
  if (!c) return 0;
  c->table_epoch++;
  return ctx_full_revalidate_carried(c);
}

/* carried_epoch_decay provided by ctx */

int epoch_bump_and_pressure(struct bastion_ctx *c) {
  if (!c) return 0;
  c->table_epoch++;
  int decayed = epoch_decay_carried(c);
  decayed += carried_epoch_decay(c);
  return decayed;
}

uint32_t epoch_compute_skew(struct bastion_ctx *c) {
  if (!c) return 0;
  uint32_t skew = 0;
  if (c->last_growth_epoch > c->table_epoch) skew = c->last_growth_epoch - c->table_epoch;
  return skew;
}

















