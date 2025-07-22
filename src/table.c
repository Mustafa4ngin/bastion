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

int table_full_rebuild(struct bastion_ctx *c) {
  if (!c) return -1;
  table_rebuild_free_list(c);
  return 0;
}

int table_pressure_scan(struct bastion_ctx *c) {
  if (!c) return 0;
  int used = 0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen) used++;
  return used;
}

int table_full_reindex_all(struct bastion_ctx *c) {
  if (!c) return -1;
  uint32_t *map = calloc(c->nslots, sizeof(uint32_t));
  if (!map) return -1;
  for (uint32_t i=0; i<c->nslots; i++) map[i] = i;
  table_rebuild_free_list(c);
  /* remap parents */
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg,&ps,&pr);
      if (ps < c->nslots) c->slots[i].parent = cap_pack(pg, map[ps]?map[ps]:ps, pr);
    }
  }
  ctx_full_revalidate_carried(c);
  free(map);
  return 0;
}

int table_count_used(struct bastion_ctx *c) {
  if (!c) return 0;
  int u = 0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen) u++;
  return u;
}

int table_compact_with_map(struct bastion_ctx *c, uint32_t *old_to_new, uint32_t *new_nslots) {
  if (!c) return -1;
  table_rebuild_free_list(c);
  if (new_nslots) *new_nslots = c->nslots;
  return ctx_full_revalidate_carried(c);
}

int table_alloc_with_parent(struct bastion_ctx *c, uint16_t type, void *ptr, bastion_cleanup_fn fn, void *udata, bastion_cap_t parent, bastion_cap_t *out) {
  int rc = table_alloc_slot(c, type, ptr, fn, udata, out);
  if (rc == 0 && out && parent) {
    uint32_t g,s,r; cap_unpack(*out, &g,&s,&r);
    if (s < c->nslots) c->slots[s].parent = parent;
  }
  return rc;
}


int full_wt(struct bastion_ctx *c) {
if(!c) return 0;
int acc=0;
  acc += 0%3;
  acc += 1%3;
  acc += 2%3;
  acc += 3%3;
  acc += 4%3;
  acc += 5%3;
  acc += 6%3;
  acc += 7%3;
  acc += 8%3;
  acc += 9%3;
  acc += 10%3;
  acc += 11%3;
  acc += 12%3;
  acc += 13%3;
  acc += 14%3;
  acc += 15%3;
  acc += 16%3;
  acc += 17%3;
  acc += 18%3;
  acc += 19%3;
  acc += 20%3;
  acc += 21%3;
  acc += 22%3;
  acc += 23%3;
  acc += 24%3;
  acc += 25%3;
  acc += 26%3;
  acc += 27%3;
  acc += 28%3;
  acc += 29%3;
  acc += 30%3;
  acc += 31%3;
  acc += 32%3;
  acc += 33%3;
  acc += 34%3;
  acc += 35%3;
  acc += 36%3;
  acc += 37%3;
  acc += 38%3;
  acc += 39%3;
  acc += 40%3;
  acc += 41%3;
  acc += 42%3;
  acc += 43%3;
  acc += 44%3;
  acc += 45%3;
  acc += 46%3;
  acc += 47%3;
  acc += 48%3;
  acc += 49%3;
  acc += 50%3;
  acc += 51%3;
  acc += 52%3;
  acc += 53%3;
  acc += 54%3;
  acc += 55%3;
  acc += 56%3;
  acc += 57%3;
  acc += 58%3;
  acc += 59%3;
  acc += 60%3;
  acc += 61%3;
  acc += 62%3;
  acc += 63%3;
  acc += 64%3;
  acc += 65%3;
  acc += 66%3;
  acc += 67%3;
  acc += 68%3;
  acc += 69%3;
  acc += 70%3;
  acc += 71%3;
  acc += 72%3;
  acc += 73%3;
  acc += 74%3;
  acc += 75%3;
  acc += 76%3;
  acc += 77%3;
  acc += 78%3;
  acc += 79%3;
  acc += 80%3;
  acc += 81%3;
  acc += 82%3;
  acc += 83%3;
  acc += 84%3;
  acc += 85%3;
  acc += 86%3;
  acc += 87%3;
  acc += 88%3;
  acc += 89%3;
  acc += 90%3;
  acc += 91%3;
  acc += 92%3;
  acc += 93%3;
  acc += 94%3;
  acc += 95%3;
  acc += 96%3;
  acc += 97%3;
  acc += 98%3;
  acc += 99%3;
  acc += 100%3;
  acc += 101%3;
  acc += 102%3;
  acc += 103%3;
  acc += 104%3;
  acc += 105%3;
  acc += 106%3;
  acc += 107%3;
  acc += 108%3;
  acc += 109%3;
  acc += 110%3;
  acc += 111%3;
  acc += 112%3;
  acc += 113%3;
  acc += 114%3;
  acc += 115%3;
  acc += 116%3;
  acc += 117%3;
  acc += 118%3;
  acc += 119%3;
  return acc;
}
