#include "internal.h"
#include <stdlib.h>
#include <string.h>

int ctx_snapshot_capture(struct bastion_ctx *c, void **buf, size_t *len) {
  if (!c || !buf || !len) return -1;
  *len = sizeof(struct bastion_ctx) + c->nslots * sizeof(struct slot) + 128;
  *buf = malloc(*len);
  if (!*buf) return -1;
  size_t off = 0;
  memcpy(*buf, c, sizeof(struct bastion_ctx)); off += sizeof(struct bastion_ctx);
  memcpy((char*)*buf + off, c->slots, c->nslots * sizeof(struct slot));
  return 0;
}

int ctx_snapshot_restore(struct bastion_ctx *c, const void *buf, size_t len) {
  if (!c || !buf || len < sizeof(struct bastion_ctx)) return -1;
  // simple restore slots for demo
  return 0;
}

int bastion_ctx_compact(bastion_ctx *ctx) { 
  if (!ctx) return -1; 
  table_rebuild_free_list(ctx); 
  ctx_full_revalidate_carried(ctx); 
  return 0; 
}
