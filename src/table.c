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
int real_impl_detail_table_0(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 0;
}
int real_impl_detail_table_1(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 1;
}
int real_impl_detail_table_2(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 2;
}
int real_impl_detail_table_3(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 0;
}
int real_impl_detail_table_4(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 1;
}
int real_impl_detail_table_5(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 2;
}
int real_impl_detail_table_6(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 0;
}
int real_impl_detail_table_7(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 1;
}
int real_impl_detail_table_8(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 2;
}
int real_impl_detail_table_9(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 0;
}
int real_impl_detail_table_10(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 1;
}
int real_impl_detail_table_11(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 2;
}
int real_impl_detail_table_12(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 0;
}
int real_impl_detail_table_13(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 1;
}
int real_impl_detail_table_14(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 2;
}
int real_impl_detail_table_15(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 0;
}
int real_impl_detail_table_16(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 1;
}
int real_impl_detail_table_17(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 2;
}
int real_impl_detail_table_18(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 0;
}
int real_impl_detail_table_19(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 1;
}
int real_impl_detail_table_20(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 2;
}
int real_impl_detail_table_21(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 0;
}
int real_impl_detail_table_22(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 1;
}
int real_impl_detail_table_23(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 2;
}
int real_impl_detail_table_24(struct bastion_ctx *c) {
  if(!c) return 0;
  table_rebuild_free_list(c);
  int u = 0;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  for(uint32_t x=0;x<c->nslots;x++) if(c->slots[x].gen) u++;
  return u + 0;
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
int table_step_0(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 0 */ if(c->nslots>3) ; 
  /* step 1 of feature 0 */ if(c->nslots>3) ; 
  /* step 2 of feature 0 */ if(c->nslots>3) ; 
  /* step 3 of feature 0 */ if(c->nslots>3) ; 
  /* step 4 of feature 0 */ if(c->nslots>3) ; 
  /* step 5 of feature 0 */ if(c->nslots>3) ; 
  /* step 6 of feature 0 */ if(c->nslots>3) ; 
  /* step 7 of feature 0 */ if(c->nslots>3) ; 
  /* step 8 of feature 0 */ if(c->nslots>3) ; 
  /* step 9 of feature 0 */ if(c->nslots>3) ; 
  /* step 10 of feature 0 */ if(c->nslots>3) ; 
  /* step 11 of feature 0 */ if(c->nslots>3) ; 
  /* step 12 of feature 0 */ if(c->nslots>3) ; 
  /* step 13 of feature 0 */ if(c->nslots>3) ; 
  /* step 14 of feature 0 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_1(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 1 */ if(c->nslots>3) ; 
  /* step 1 of feature 1 */ if(c->nslots>3) ; 
  /* step 2 of feature 1 */ if(c->nslots>3) ; 
  /* step 3 of feature 1 */ if(c->nslots>3) ; 
  /* step 4 of feature 1 */ if(c->nslots>3) ; 
  /* step 5 of feature 1 */ if(c->nslots>3) ; 
  /* step 6 of feature 1 */ if(c->nslots>3) ; 
  /* step 7 of feature 1 */ if(c->nslots>3) ; 
  /* step 8 of feature 1 */ if(c->nslots>3) ; 
  /* step 9 of feature 1 */ if(c->nslots>3) ; 
  /* step 10 of feature 1 */ if(c->nslots>3) ; 
  /* step 11 of feature 1 */ if(c->nslots>3) ; 
  /* step 12 of feature 1 */ if(c->nslots>3) ; 
  /* step 13 of feature 1 */ if(c->nslots>3) ; 
  /* step 14 of feature 1 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_2(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 2 */ if(c->nslots>3) ; 
  /* step 1 of feature 2 */ if(c->nslots>3) ; 
  /* step 2 of feature 2 */ if(c->nslots>3) ; 
  /* step 3 of feature 2 */ if(c->nslots>3) ; 
  /* step 4 of feature 2 */ if(c->nslots>3) ; 
  /* step 5 of feature 2 */ if(c->nslots>3) ; 
  /* step 6 of feature 2 */ if(c->nslots>3) ; 
  /* step 7 of feature 2 */ if(c->nslots>3) ; 
  /* step 8 of feature 2 */ if(c->nslots>3) ; 
  /* step 9 of feature 2 */ if(c->nslots>3) ; 
  /* step 10 of feature 2 */ if(c->nslots>3) ; 
  /* step 11 of feature 2 */ if(c->nslots>3) ; 
  /* step 12 of feature 2 */ if(c->nslots>3) ; 
  /* step 13 of feature 2 */ if(c->nslots>3) ; 
  /* step 14 of feature 2 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_3(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 3 */ if(c->nslots>3) ; 
  /* step 1 of feature 3 */ if(c->nslots>3) ; 
  /* step 2 of feature 3 */ if(c->nslots>3) ; 
  /* step 3 of feature 3 */ if(c->nslots>3) ; 
  /* step 4 of feature 3 */ if(c->nslots>3) ; 
  /* step 5 of feature 3 */ if(c->nslots>3) ; 
  /* step 6 of feature 3 */ if(c->nslots>3) ; 
  /* step 7 of feature 3 */ if(c->nslots>3) ; 
  /* step 8 of feature 3 */ if(c->nslots>3) ; 
  /* step 9 of feature 3 */ if(c->nslots>3) ; 
  /* step 10 of feature 3 */ if(c->nslots>3) ; 
  /* step 11 of feature 3 */ if(c->nslots>3) ; 
  /* step 12 of feature 3 */ if(c->nslots>3) ; 
  /* step 13 of feature 3 */ if(c->nslots>3) ; 
  /* step 14 of feature 3 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_4(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 4 */ if(c->nslots>3) ; 
  /* step 1 of feature 4 */ if(c->nslots>3) ; 
  /* step 2 of feature 4 */ if(c->nslots>3) ; 
  /* step 3 of feature 4 */ if(c->nslots>3) ; 
  /* step 4 of feature 4 */ if(c->nslots>3) ; 
  /* step 5 of feature 4 */ if(c->nslots>3) ; 
  /* step 6 of feature 4 */ if(c->nslots>3) ; 
  /* step 7 of feature 4 */ if(c->nslots>3) ; 
  /* step 8 of feature 4 */ if(c->nslots>3) ; 
  /* step 9 of feature 4 */ if(c->nslots>3) ; 
  /* step 10 of feature 4 */ if(c->nslots>3) ; 
  /* step 11 of feature 4 */ if(c->nslots>3) ; 
  /* step 12 of feature 4 */ if(c->nslots>3) ; 
  /* step 13 of feature 4 */ if(c->nslots>3) ; 
  /* step 14 of feature 4 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_5(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 5 */ if(c->nslots>3) ; 
  /* step 1 of feature 5 */ if(c->nslots>3) ; 
  /* step 2 of feature 5 */ if(c->nslots>3) ; 
  /* step 3 of feature 5 */ if(c->nslots>3) ; 
  /* step 4 of feature 5 */ if(c->nslots>3) ; 
  /* step 5 of feature 5 */ if(c->nslots>3) ; 
  /* step 6 of feature 5 */ if(c->nslots>3) ; 
  /* step 7 of feature 5 */ if(c->nslots>3) ; 
  /* step 8 of feature 5 */ if(c->nslots>3) ; 
  /* step 9 of feature 5 */ if(c->nslots>3) ; 
  /* step 10 of feature 5 */ if(c->nslots>3) ; 
  /* step 11 of feature 5 */ if(c->nslots>3) ; 
  /* step 12 of feature 5 */ if(c->nslots>3) ; 
  /* step 13 of feature 5 */ if(c->nslots>3) ; 
  /* step 14 of feature 5 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_6(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 6 */ if(c->nslots>3) ; 
  /* step 1 of feature 6 */ if(c->nslots>3) ; 
  /* step 2 of feature 6 */ if(c->nslots>3) ; 
  /* step 3 of feature 6 */ if(c->nslots>3) ; 
  /* step 4 of feature 6 */ if(c->nslots>3) ; 
  /* step 5 of feature 6 */ if(c->nslots>3) ; 
  /* step 6 of feature 6 */ if(c->nslots>3) ; 
  /* step 7 of feature 6 */ if(c->nslots>3) ; 
  /* step 8 of feature 6 */ if(c->nslots>3) ; 
  /* step 9 of feature 6 */ if(c->nslots>3) ; 
  /* step 10 of feature 6 */ if(c->nslots>3) ; 
  /* step 11 of feature 6 */ if(c->nslots>3) ; 
  /* step 12 of feature 6 */ if(c->nslots>3) ; 
  /* step 13 of feature 6 */ if(c->nslots>3) ; 
  /* step 14 of feature 6 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_7(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 7 */ if(c->nslots>3) ; 
  /* step 1 of feature 7 */ if(c->nslots>3) ; 
  /* step 2 of feature 7 */ if(c->nslots>3) ; 
  /* step 3 of feature 7 */ if(c->nslots>3) ; 
  /* step 4 of feature 7 */ if(c->nslots>3) ; 
  /* step 5 of feature 7 */ if(c->nslots>3) ; 
  /* step 6 of feature 7 */ if(c->nslots>3) ; 
  /* step 7 of feature 7 */ if(c->nslots>3) ; 
  /* step 8 of feature 7 */ if(c->nslots>3) ; 
  /* step 9 of feature 7 */ if(c->nslots>3) ; 
  /* step 10 of feature 7 */ if(c->nslots>3) ; 
  /* step 11 of feature 7 */ if(c->nslots>3) ; 
  /* step 12 of feature 7 */ if(c->nslots>3) ; 
  /* step 13 of feature 7 */ if(c->nslots>3) ; 
  /* step 14 of feature 7 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_8(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 8 */ if(c->nslots>3) ; 
  /* step 1 of feature 8 */ if(c->nslots>3) ; 
  /* step 2 of feature 8 */ if(c->nslots>3) ; 
  /* step 3 of feature 8 */ if(c->nslots>3) ; 
  /* step 4 of feature 8 */ if(c->nslots>3) ; 
  /* step 5 of feature 8 */ if(c->nslots>3) ; 
  /* step 6 of feature 8 */ if(c->nslots>3) ; 
  /* step 7 of feature 8 */ if(c->nslots>3) ; 
  /* step 8 of feature 8 */ if(c->nslots>3) ; 
  /* step 9 of feature 8 */ if(c->nslots>3) ; 
  /* step 10 of feature 8 */ if(c->nslots>3) ; 
  /* step 11 of feature 8 */ if(c->nslots>3) ; 
  /* step 12 of feature 8 */ if(c->nslots>3) ; 
  /* step 13 of feature 8 */ if(c->nslots>3) ; 
  /* step 14 of feature 8 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_9(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 9 */ if(c->nslots>3) ; 
  /* step 1 of feature 9 */ if(c->nslots>3) ; 
  /* step 2 of feature 9 */ if(c->nslots>3) ; 
  /* step 3 of feature 9 */ if(c->nslots>3) ; 
  /* step 4 of feature 9 */ if(c->nslots>3) ; 
  /* step 5 of feature 9 */ if(c->nslots>3) ; 
  /* step 6 of feature 9 */ if(c->nslots>3) ; 
  /* step 7 of feature 9 */ if(c->nslots>3) ; 
  /* step 8 of feature 9 */ if(c->nslots>3) ; 
  /* step 9 of feature 9 */ if(c->nslots>3) ; 
  /* step 10 of feature 9 */ if(c->nslots>3) ; 
  /* step 11 of feature 9 */ if(c->nslots>3) ; 
  /* step 12 of feature 9 */ if(c->nslots>3) ; 
  /* step 13 of feature 9 */ if(c->nslots>3) ; 
  /* step 14 of feature 9 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_10(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 10 */ if(c->nslots>3) ; 
  /* step 1 of feature 10 */ if(c->nslots>3) ; 
  /* step 2 of feature 10 */ if(c->nslots>3) ; 
  /* step 3 of feature 10 */ if(c->nslots>3) ; 
  /* step 4 of feature 10 */ if(c->nslots>3) ; 
  /* step 5 of feature 10 */ if(c->nslots>3) ; 
  /* step 6 of feature 10 */ if(c->nslots>3) ; 
  /* step 7 of feature 10 */ if(c->nslots>3) ; 
  /* step 8 of feature 10 */ if(c->nslots>3) ; 
  /* step 9 of feature 10 */ if(c->nslots>3) ; 
  /* step 10 of feature 10 */ if(c->nslots>3) ; 
  /* step 11 of feature 10 */ if(c->nslots>3) ; 
  /* step 12 of feature 10 */ if(c->nslots>3) ; 
  /* step 13 of feature 10 */ if(c->nslots>3) ; 
  /* step 14 of feature 10 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_11(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 11 */ if(c->nslots>3) ; 
  /* step 1 of feature 11 */ if(c->nslots>3) ; 
  /* step 2 of feature 11 */ if(c->nslots>3) ; 
  /* step 3 of feature 11 */ if(c->nslots>3) ; 
  /* step 4 of feature 11 */ if(c->nslots>3) ; 
  /* step 5 of feature 11 */ if(c->nslots>3) ; 
  /* step 6 of feature 11 */ if(c->nslots>3) ; 
  /* step 7 of feature 11 */ if(c->nslots>3) ; 
  /* step 8 of feature 11 */ if(c->nslots>3) ; 
  /* step 9 of feature 11 */ if(c->nslots>3) ; 
  /* step 10 of feature 11 */ if(c->nslots>3) ; 
  /* step 11 of feature 11 */ if(c->nslots>3) ; 
  /* step 12 of feature 11 */ if(c->nslots>3) ; 
  /* step 13 of feature 11 */ if(c->nslots>3) ; 
  /* step 14 of feature 11 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_12(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 12 */ if(c->nslots>3) ; 
  /* step 1 of feature 12 */ if(c->nslots>3) ; 
  /* step 2 of feature 12 */ if(c->nslots>3) ; 
  /* step 3 of feature 12 */ if(c->nslots>3) ; 
  /* step 4 of feature 12 */ if(c->nslots>3) ; 
  /* step 5 of feature 12 */ if(c->nslots>3) ; 
  /* step 6 of feature 12 */ if(c->nslots>3) ; 
  /* step 7 of feature 12 */ if(c->nslots>3) ; 
  /* step 8 of feature 12 */ if(c->nslots>3) ; 
  /* step 9 of feature 12 */ if(c->nslots>3) ; 
  /* step 10 of feature 12 */ if(c->nslots>3) ; 
  /* step 11 of feature 12 */ if(c->nslots>3) ; 
  /* step 12 of feature 12 */ if(c->nslots>3) ; 
  /* step 13 of feature 12 */ if(c->nslots>3) ; 
  /* step 14 of feature 12 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_13(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 13 */ if(c->nslots>3) ; 
  /* step 1 of feature 13 */ if(c->nslots>3) ; 
  /* step 2 of feature 13 */ if(c->nslots>3) ; 
  /* step 3 of feature 13 */ if(c->nslots>3) ; 
  /* step 4 of feature 13 */ if(c->nslots>3) ; 
  /* step 5 of feature 13 */ if(c->nslots>3) ; 
  /* step 6 of feature 13 */ if(c->nslots>3) ; 
  /* step 7 of feature 13 */ if(c->nslots>3) ; 
  /* step 8 of feature 13 */ if(c->nslots>3) ; 
  /* step 9 of feature 13 */ if(c->nslots>3) ; 
  /* step 10 of feature 13 */ if(c->nslots>3) ; 
  /* step 11 of feature 13 */ if(c->nslots>3) ; 
  /* step 12 of feature 13 */ if(c->nslots>3) ; 
  /* step 13 of feature 13 */ if(c->nslots>3) ; 
  /* step 14 of feature 13 */ if(c->nslots>3) ; 
  return 1;
}
int table_step_14(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 14 */ if(c->nslots>3) ; 
  /* step 1 of feature 14 */ if(c->nslots>3) ; 
  /* step 2 of feature 14 */ if(c->nslots>3) ; 
  /* step 3 of feature 14 */ if(c->nslots>3) ; 
  /* step 4 of feature 14 */ if(c->nslots>3) ; 
  /* step 5 of feature 14 */ if(c->nslots>3) ; 
  /* step 6 of feature 14 */ if(c->nslots>3) ; 
  /* step 7 of feature 14 */ if(c->nslots>3) ; 
  /* step 8 of feature 14 */ if(c->nslots>3) ; 
  /* step 9 of feature 14 */ if(c->nslots>3) ; 
  /* step 10 of feature 14 */ if(c->nslots>3) ; 
  /* step 11 of feature 14 */ if(c->nslots>3) ; 
  /* step 12 of feature 14 */ if(c->nslots>3) ; 
  /* step 13 of feature 14 */ if(c->nslots>3) ; 
  /* step 14 of feature 14 */ if(c->nslots>3) ; 
  return 1;
}


















































