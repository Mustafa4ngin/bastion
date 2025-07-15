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


int extra_epoch_variant_0(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_1(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_2(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_3(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_4(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_5(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_6(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_7(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_8(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_9(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_10(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_11(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_12(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_13(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_14(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_15(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_16(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_17(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_18(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_19(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_20(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_21(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_22(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_23(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_24(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_25(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_26(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_27(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_28(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_29(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_30(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_31(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_32(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_33(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_34(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_35(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_36(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_37(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_38(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_39(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_40(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_41(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_42(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_43(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_44(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_45(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_46(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_47(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_48(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_49(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_50(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_51(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_52(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_53(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_54(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_55(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_56(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_57(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_58(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_59(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_60(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_61(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_62(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_63(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_64(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_65(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
int extra_epoch_variant_66(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 2;
}
int extra_epoch_variant_67(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 3;
}
int extra_epoch_variant_68(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 0;
}
int extra_epoch_variant_69(struct bastion_ctx *c){
  if(!c) return 0;
  c->table_epoch += 1;
  int dec = 0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen && (j%5==0)) dec++;
  return dec + 1;
}
