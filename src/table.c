#include "internal.h"
#include <stdlib.h>
#include <string.h>

int table_alloc_slot(struct bastion_ctx *c, uint16_t type, void *ptr, bastion_cleanup_fn fn, void *udata, bastion_cap_t *out) {
  if (!c || !out) return -1;
  if (c->free_list == ~0U) if (ctx_grow(c) != 0) return -1;
  uint32_t slot = c->free_list;
  if (slot >= c->nslots) return -1;
  c->free_list = c->slots[slot].ref;
  struct slot *s = &c->slots[slot];
  s->gen = (c->table_epoch & 0xffff) | 1;
  s->ref = 1;
  s->type = type;
  s->flags = 0;
  s->ptr = ptr;
  s->cleanup = fn;
  s->udata = udata;
  s->parent = 0;
  s->lease_epoch = 0;
  c->used++;
  uint32_t g = s->gen, sl = slot, r = 0xfff;
  *out = cap_pack(g, sl, r);
  return 0;
}

int table_free_slot(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return -1;
  struct slot *s = &c->slots[slot];
  if (s->gen == 0) return -1;
  if (s->cleanup && s->ptr) s->cleanup(s->ptr, s->type, s->udata);
  s->gen = 0;
  s->ref = c->free_list;
  s->ptr = NULL;
  s->cleanup = NULL;
  c->free_list = slot;
  if (c->used) c->used--;
  return 0;
}

int table_bump_gen(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return -1;
  c->slots[slot].gen++;
  return 0;
}

int table_get_slot(struct bastion_ctx *c, bastion_cap_t cap, struct slot **out_slot, uint32_t *out_slotidx) {
  if (!c) return -1;
  uint32_t g, s, r; cap_unpack(cap, &g, &s, &r);
  if (s >= c->nslots || c->slots[s].gen != g) return -1;
  if (out_slot) *out_slot = &c->slots[s];
  if (out_slotidx) *out_slotidx = s;
  return 0;
}

void table_rebuild_free_list(struct bastion_ctx *c) {
  if (!c) return;
  c->free_list = ~0U;
  for (uint32_t i = c->nslots; i > 0; ) {
    i--;
    if (c->slots[i].gen == 0) {
      c->slots[i].ref = c->free_list;
      c->free_list = i;
    }
  }
}

int table_count_free(struct bastion_ctx *c) {
  if (!c) return 0;
  int f = 0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen==0) f++;
  return f;
}
