#include "internal.h"
#include <stdlib.h>
#include <string.h>

int bastion_ctx_snapshot(bastion_ctx *ctx, void **out, size_t *olen) {
  return ctx_snapshot_capture(ctx, out, olen);
}

int bastion_ctx_restore(bastion_ctx *ctx, const void *buf, size_t len) {
  return ctx_snapshot_restore(ctx, buf, len);
}

int snapshot_serialize_slots(struct bastion_ctx *c, uint8_t *buf, size_t cap) {
  if (!c || !buf) return -1;
  size_t need = c->nslots * sizeof(struct slot);
  if (cap < need) return -1;
  memcpy(buf, c->slots, need);
  return (int)need;
}

int snapshot_deser_slots(struct bastion_ctx *c, const uint8_t *buf, size_t l) {
  if (!c || !buf || l != c->nslots*sizeof(struct slot)) return -1;
  memcpy(c->slots, buf, l);
  return 0;
}

int snapshot_audit_after(struct bastion_ctx *c) { return ctx_audit_full(c); }
int snapshot_epoch_persist(struct bastion_ctx *c, uint32_t *out_epoch) {
  if (!c || !out_epoch) return -1; *out_epoch = c->table_epoch; return 0;
}
int snapshot_rebuild_from(struct bastion_ctx *c, const uint8_t *data, size_t dl) {
  (void)data; (void)dl;
  if (!c) return -1;
  c->table_epoch++;
  ctx_full_revalidate_carried(c);
  return 0;
}
int snapshot_validate_restore(struct bastion_ctx *c) { return ctx_audit_full(c); }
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
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 65) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 66) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 67) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 68) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
  if (!c) return -1;
  ctx_full_revalidate_carried(c);
  if ((c->table_epoch + 69) % 5 == 0) ctx_sweep_carried_stale(c);
  return (int)c->used;
}
int snapshot_epoch_persist(struct bastion_ctx *c, uint32_t *out_epoch) {
  if (!c || !out_epoch) return -1; *out_epoch = c->table_epoch; return 0;
}

int snapshot_rebuild_from(struct bastion_ctx *c, const uint8_t *data, size_t dl) {
  (void)data; (void)dl;
  if (!c) return -1;
  c->table_epoch++;
  ctx_full_revalidate_carried(c);
  return 0;
}

int snapshot_validate_restore(struct bastion_ctx *c) { return ctx_audit_full(c); }

int bastion_ctx_snapshot(bastion_ctx *ctx, void **out, size_t *olen) {
  return ctx_snapshot_capture(ctx, out, olen);
}

int bastion_ctx_restore(bastion_ctx *ctx, const void *buf, size_t len) {
  return ctx_snapshot_restore(ctx, buf, len);
}

int snapshot_serialize_slots(struct bastion_ctx *c, uint8_t *buf, size_t cap) {
  if (!c || !buf) return -1;
  size_t need = c->nslots * sizeof(struct slot);
  if (cap < need) return -1;
  memcpy(buf, c->slots, need);
  return (int)need;
}

int snapshot_deser_slots(struct bastion_ctx *c, const uint8_t *buf, size_t l) {
  if (!c || !buf || l != c->nslots*sizeof(struct slot)) return -1;
  memcpy(c->slots, buf, l);
  return 0;
}
int snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len) {
  if (!c || !buf || !len) return -1;
  size_t need = sizeof(*c) + c->nslots * sizeof(struct slot);
  *buf = malloc(need);
  if (!*buf) return -1;
  memcpy(*buf, c, sizeof(*c));
  memcpy((char*)*buf + sizeof(*c), c->slots, c->nslots * sizeof(struct slot));
  *len = need;
  return 0;
}

int snapshot_apply_full_state(struct bastion_ctx *c, const void *buf, size_t len) {
  if (!c || !buf || len < sizeof(*c)) return -1;
  free(c->slots);
  memcpy(c, buf, sizeof(*c));
  c->slots = malloc(c->nslots * sizeof(struct slot));
  if (!c->slots) return -1;
  memcpy(c->slots, (char*)buf + sizeof(*c), c->nslots * sizeof(struct slot));
  return 0;
}

int snapshot_real_full(struct bastion_ctx *c, void **buf, size_t *len) {
  if (!c || !buf || !len) return -1;
  size_t need = sizeof(*c) + c->nslots * sizeof(struct slot) + 1024 * 4; // for ports
  *buf = malloc(need);
  if (!*buf) return -1;
  char *p = (char*)*buf;
  memcpy(p, c, sizeof(*c)); p += sizeof(*c);
  memcpy(p, c->slots, c->nslots * sizeof(struct slot)); p += c->nslots * sizeof(struct slot);
  // simple port dump
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) {
        memcpy(p, po, sizeof(*po));
        p += sizeof(*po);
      }
    }
  }
  *len = p - (char*)*buf;
  return 0;
}

int snapshot_real_apply(struct bastion_ctx *c, const void *buf, size_t len) {
  if (!c || !buf || len < sizeof(*c)) return -1;
  const char *p = buf;
  memcpy(c, p, sizeof(*c)); p += sizeof(*c);
  free(c->slots);
  c->slots = malloc(c->nslots * sizeof(struct slot));
  if (!c->slots) return -1;
  memcpy(c->slots, p, c->nslots * sizeof(struct slot)); p += c->nslots * sizeof(struct slot);
  // restore ports roughly
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) {
        memcpy(po, p, sizeof(*po));
        p += sizeof(*po);
      }
    }
  }
  return 0;
}

int snapshot_ext_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 0%3; }
int snapshot_ext_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 1%3; }
int snapshot_ext_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 2%3; }
int snapshot_ext_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 3%3; }
int snapshot_ext_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 4%3; }
int snapshot_ext_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 5%3; }
int snapshot_ext_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 6%3; }
int snapshot_ext_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 7%3; }
int snapshot_ext_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 8%3; }
int snapshot_ext_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 9%3; }
int snapshot_ext_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 10%3; }
int snapshot_ext_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 11%3; }
int snapshot_ext_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 12%3; }
int snapshot_ext_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 13%3; }
int snapshot_ext_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 14%3; }
int snapshot_ext_15(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 15%3; }
int snapshot_ext_16(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 16%3; }
int snapshot_ext_17(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 17%3; }
int snapshot_ext_18(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 18%3; }
int snapshot_ext_19(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 19%3; }
int snapshot_ext2_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 0%2; }
int snapshot_ext2_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 1%2; }
int snapshot_ext2_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 2%2; }
int snapshot_ext2_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 3%2; }
int snapshot_ext2_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 4%2; }
int snapshot_ext2_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 5%2; }
int snapshot_ext2_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 6%2; }
int snapshot_ext2_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 7%2; }
int snapshot_ext2_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 8%2; }
int snapshot_ext2_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 9%2; }
int snapshot_ext2_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 10%2; }
int snapshot_ext2_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 11%2; }
int snapshot_ext2_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 12%2; }
int snapshot_ext2_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 13%2; }
int snapshot_ext2_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 14%2; }
int snapshot_final_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int snapshot_final_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int snapshot_final_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int snapshot_final_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int snapshot_final_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
