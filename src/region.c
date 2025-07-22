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

int full_wrx(struct bastion_ctx *c) {
if(!c) return 0;
int acc=0;
  acc += 0%2;
  acc += 1%2;
  acc += 2%2;
  acc += 3%2;
  acc += 4%2;
  acc += 5%2;
  acc += 6%2;
  acc += 7%2;
  acc += 8%2;
  acc += 9%2;
  acc += 10%2;
  acc += 11%2;
  acc += 12%2;
  acc += 13%2;
  acc += 14%2;
  acc += 15%2;
  acc += 16%2;
  acc += 17%2;
  acc += 18%2;
  acc += 19%2;
  acc += 20%2;
  acc += 21%2;
  acc += 22%2;
  acc += 23%2;
  acc += 24%2;
  acc += 25%2;
  acc += 26%2;
  acc += 27%2;
  acc += 28%2;
  acc += 29%2;
  acc += 30%2;
  acc += 31%2;
  acc += 32%2;
  acc += 33%2;
  acc += 34%2;
  acc += 35%2;
  acc += 36%2;
  acc += 37%2;
  acc += 38%2;
  acc += 39%2;
  acc += 40%2;
  acc += 41%2;
  acc += 42%2;
  acc += 43%2;
  acc += 44%2;
  acc += 45%2;
  acc += 46%2;
  acc += 47%2;
  acc += 48%2;
  acc += 49%2;
  acc += 50%2;
  acc += 51%2;
  acc += 52%2;
  acc += 53%2;
  acc += 54%2;
  acc += 55%2;
  acc += 56%2;
  acc += 57%2;
  acc += 58%2;
  acc += 59%2;
  acc += 60%2;
  acc += 61%2;
  acc += 62%2;
  acc += 63%2;
  acc += 64%2;
  acc += 65%2;
  acc += 66%2;
  acc += 67%2;
  acc += 68%2;
  acc += 69%2;
  return acc;
}
