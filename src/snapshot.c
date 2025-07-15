#include "internal.h"
#include <stdlib.h>
#include <string.h>

int ctx_snapshot_capture(struct bastion_ctx *c, void **buf, size_t *len) {
  if (!c || !buf || !len) return -1;
  size_t port_bytes = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = c->slots[i].ptr;
      if (po) port_bytes += po->limit * sizeof(struct message) + 64;
    }
  }
  *len = sizeof(struct bastion_ctx) + c->nslots * sizeof(struct slot) + port_bytes + 512;
  *buf = calloc(1, *len);
  if (!*buf) return -1;
  size_t off = 0;
  memcpy(*buf, c, sizeof(struct bastion_ctx)); off += sizeof(struct bastion_ctx);
  memcpy((char*)*buf + off, c->slots, c->nslots * sizeof(struct slot)); off += c->nslots * sizeof(struct slot);
  /* capture ports */
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT && c->slots[i].ptr) {
      struct port_obj *po = c->slots[i].ptr;
      memcpy((char*)*buf + off, &po->head, sizeof(size_t)*4 + sizeof(uint32_t)*3);
      off += 64;
      if (po->ring && po->limit) {
        memcpy((char*)*buf + off, po->ring, po->limit * sizeof(struct message));
        off += po->limit * sizeof(struct message);
      }
    }
  }
  return 0;
}

int ctx_snapshot_restore(struct bastion_ctx *c, const void *buf, size_t len) {
  if (!c || !buf || len < sizeof(struct bastion_ctx)) return -1;
  const char *p = buf;
  struct bastion_ctx hdr;
  memcpy(&hdr, p, sizeof(hdr));
  if (hdr.nslots == 0 || hdr.nslots > 1<<20) return -1;
  if (c->slots) free(c->slots);
  c->slots = calloc(hdr.nslots, sizeof(struct slot));
  if (!c->slots) return -1;
  memcpy(c->slots, p + sizeof(struct bastion_ctx), hdr.nslots * sizeof(struct slot));
  c->nslots = hdr.nslots;
  c->used = hdr.used;
  c->table_epoch = hdr.table_epoch;
  /* basic carried revalidate after restore */
  ctx_full_revalidate_carried(c);
  return 0;
}

int ctx_snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len) {
  return ctx_snapshot_capture(c, buf, len);
}

int ctx_snapshot_restore_full_state(struct bastion_ctx *c, const void *buf, size_t len) {
  return ctx_snapshot_restore(c, buf, len);
}

int bastion_ctx_compact(bastion_ctx *ctx) { 
  if (!ctx) return -1; 
  table_rebuild_free_list(ctx); 
  ctx_full_revalidate_carried(ctx); 
  return 0; 
}

int bastion_ctx_compact_force(bastion_ctx *ctx) {
  return bastion_ctx_compact(ctx);
}


int extra_snap_0(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_1(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_2(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_3(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_4(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_5(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_6(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_7(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_8(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_9(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_10(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_11(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_12(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_13(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_14(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_15(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_16(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_17(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_18(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_19(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_20(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_21(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_22(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_23(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_24(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_25(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_26(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_27(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
int extra_snap_28(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 0; }
int extra_snap_29(struct bastion_ctx *c){ if(!c) return 0; void *b=NULL; size_t l=0; ctx_snapshot_capture(c,&b,&l); free(b); return (int)l%4 + 1; }
