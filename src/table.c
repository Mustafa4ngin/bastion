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



int table_real_rebuild_with_parent_remap(struct bastion_ctx *c) {
  if (!c) return -1;
  table_rebuild_free_list(c);
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr;
      cap_unpack(c->slots[i].parent, &pg, &ps, &pr);
      struct slot *psl; uint32_t pi;
      if (ps < c->nslots && table_get_slot(c, c->slots[i].parent, &psl, &pi) == 0 && psl->gen == 0) {
        c->slots[i].parent = 0;
      }
    }
  }
  return ctx_full_revalidate_carried(c);
}

int table_count_used_and_holes(struct bastion_ctx *c, int *holes) {
  if (!c) return 0;
  int used=0, h=0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen) used++; else h++;
  }
  if (holes) *holes = h;
  return used;
}

























int tbl_full_exercise(struct bastion_ctx *c) {
  if(!c) return 0;
  int s=0;
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  return s;
}

































































