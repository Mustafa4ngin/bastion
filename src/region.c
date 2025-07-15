#include "internal.h"
#include <stdlib.h>
#include <string.h>

typedef struct { size_t size, capacity; uint8_t *data; } region_obj;

static void region_cleanup(void *p, uint16_t t, void *u) {
  region_obj *r = p; if (r) { free(r->data); free(r); }
}

int bastion_create_region(bastion_ctx *ctx, size_t init, bastion_cap_t *out) {
  if (!ctx || !out) return -1;
  region_obj *r = calloc(1, sizeof(*r));
  if (!r) return -1;
  r->capacity = init ? init : 4096;
  r->data = calloc(r->capacity, 1);
  if (!r->data) { free(r); return -1; }
  r->size = 0;
  return bastion_create(ctx, BASTION_TYPE_REGION, r, region_cleanup, NULL, out);
}

int bastion_region_resize(bastion_ctx *ctx, bastion_cap_t reg, size_t sz) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, reg, &s, &i)) return -1;
  region_obj *r = s->ptr;
  if (!r) return -1;
  if (sz > r->capacity) {
    uint8_t *nd = realloc(r->data, sz);
    if (!nd) return -1;
    r->data = nd;
    r->capacity = sz;
  }
  r->size = sz;
  return 0;
}

int bastion_region_write(bastion_ctx *ctx, bastion_cap_t reg, size_t off, const void *src, size_t len) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, reg, &s, &i)) return -1;
  region_obj *r = s->ptr;
  if (!r || off + len > r->size) return -1;
  memcpy(r->data + off, src, len);
  return 0;
}

int bastion_region_read(bastion_ctx *ctx, bastion_cap_t reg, size_t off, void *dst, size_t len) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, reg, &s, &i)) return -1;
  region_obj *r = s->ptr;
  if (!r || off + len > r->size) return -1;
  memcpy(dst, r->data + off, len);
  return 0;
}

int bastion_region_fill(bastion_ctx *ctx, bastion_cap_t reg, uint8_t v) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, reg, &s, &i)) return -1;
  region_obj *r = s->ptr;
  if (!r) return -1;
  memset(r->data, v, r->size);
  return 0;
}

int bastion_region_copy(bastion_ctx *ctx, bastion_cap_t dst, bastion_cap_t src, size_t off, size_t len) {
  struct slot *sd, *ss; uint32_t id, is;
  if (table_get_slot(ctx, dst, &sd, &id) || table_get_slot(ctx, src, &ss, &is)) return -1;
  region_obj *rd = sd->ptr, *rs = ss->ptr;
  if (!rd || !rs || off + len > rs->size || off + len > rd->size) return -1;
  memcpy(rd->data + off, rs->data + off, len);
  return 0;
}

