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


int extra_table_work_0(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_1(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_2(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_3(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_4(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_5(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_6(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_7(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_8(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_9(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_10(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_11(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_12(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_13(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_14(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_15(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_16(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_17(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_18(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_19(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_20(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_21(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_22(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_23(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_24(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_25(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_26(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_27(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_28(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_29(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_30(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_31(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_32(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_33(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_34(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_35(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_36(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_37(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_38(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_39(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_40(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_41(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_42(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_43(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_44(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_45(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_46(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_47(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_48(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_49(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_50(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_51(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_52(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_53(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_54(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_55(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_56(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_57(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_58(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_59(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
int extra_table_work_60(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 0;
}
int extra_table_work_61(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 1;
}
int extra_table_work_62(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 2;
}
int extra_table_work_63(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 3;
}
int extra_table_work_64(struct bastion_ctx *c){
  if(!c) return 0;
  int u=0;
  for(uint32_t j=0;j<c->nslots;j++) if(c->slots[j].gen) u++;
  table_rebuild_free_list(c);
  return u + 4;
}
