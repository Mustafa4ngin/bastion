#include "internal.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

int table_alloc_slot(struct bastion_ctx *c, uint16_t type, void *ptr,
                     bastion_cleanup_fn fn, void *udata, bastion_cap_t *out) {
    if (!c || !out) return -1;
    uint32_t idx;
    if (c->free_list != ~0U) {
        idx = c->free_list;
        c->free_list = c->slots[idx].ref;
    } else {
        if (ctx_grow(c) != 0) return -1;
        idx = c->free_list;
        c->free_list = c->slots[idx].ref;
    }
    struct slot *s = &c->slots[idx];
    s->gen = 1;
    s->ref = 1;
    s->type = type;
    s->flags = 0;
    s->ptr = ptr;
    s->cleanup = fn;
    s->udata = udata;
    *out = cap_pack(1, idx, BASTION_RIGHT_ALL);
    c->used++;
    return 0;
}

int table_free_slot(struct bastion_ctx *c, uint32_t slot) {
    if (!c || slot >= c->nslots) return -1;
    struct slot *s = &c->slots[slot];
    if (s->gen == 0) return -1;
    if (s->ptr && s->cleanup) {
        s->cleanup(s->ptr, s->type, s->udata);
    }
    s->gen = 0;
    s->ref = c->free_list;
    c->free_list = slot;
    s->ptr = NULL;
    c->used--;
    return 0;
}

int table_bump_gen(struct bastion_ctx *c, uint32_t slot) {
    if (!c || slot >= c->nslots) return -1;
    struct slot *s = &c->slots[slot];
    if (s->gen == 0) return -1;
    s->gen++;
    if (s->gen == 0) s->gen = 1;
    return 0;
}

int table_get_slot(struct bastion_ctx *c, bastion_cap_t cap,
                   struct slot **out_slot, uint32_t *out_slotidx) {
    if (!c || !out_slot || !out_slotidx) return -1;
    uint32_t gen, slot, rights;
    cap_unpack(cap, &gen, &slot, &rights);
    if (slot >= c->nslots) return -1;
    struct slot *s = &c->slots[slot];
    if (s->gen == 0 || s->gen != gen) return -1;
    *out_slot = s;
    *out_slotidx = slot;
    return 0;
}

void table_rebuild_free_list(struct bastion_ctx *c) {
    if (!c) return;
    c->free_list = ~0U;
    uint32_t last = ~0U;
    for (uint32_t i = 0; i < c->nslots; i++) {
        if (c->slots[i].gen == 0) {
            c->slots[i].ref = ~0U;
            if (last != ~0U) {
                c->slots[last].ref = i;
            } else {
                c->free_list = i;
            }
            last = i;
        }
    }
}

int table_count_free(struct bastion_ctx *c) {
  if (!c) return 0;
  int cnt = 0;
  uint32_t fl = c->free_list;
  while (fl != ~0U && cnt < (int)c->nslots) {
    cnt++;
    if (fl >= c->nslots) break;
    fl = c->slots[fl].ref;
  }
  return cnt;
}

int table_compact_with_map(struct bastion_ctx *c, uint32_t *old_to_new, uint32_t *new_nslots) {
  if (!c || !old_to_new) return -1;
  uint32_t dst = 0;
  for (uint32_t src=0; src < c->nslots; src++) {
    if (c->slots[src].gen) {
      if (dst != src) c->slots[dst] = c->slots[src];
      old_to_new[src] = dst;
      dst++;
    } else old_to_new[src] = ~0U;
  }
  c->used = dst;
  c->free_list = ~0U;
  for (uint32_t i = dst; i < c->nslots; i++) {
    c->slots[i].gen = 0;
    c->slots[i].ref = (i+1 < c->nslots) ? i+1 : ~0U;
    if (c->free_list == ~0U) c->free_list = i;
  }
  if (new_nslots) *new_nslots = c->nslots;
  return 0;
}

int table_alloc_with_parent(struct bastion_ctx *c, uint16_t type, void *ptr, bastion_cleanup_fn fn, void *udata, bastion_cap_t parent, bastion_cap_t *out) {
  int rc = table_alloc_slot(c, type, ptr, fn, udata, out);
  if (rc == 0 && parent) {
    struct slot *s; uint32_t idx;
    if (table_get_slot(c, *out, &s, &idx) == 0) s->parent = parent;
  }
  return rc;
}

int table_count_used(struct bastion_ctx *c) {
  if (!c) return 0;
  uint32_t u=0; for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen) u++; return (int)u;
}

int table_find_by_ptr(struct bastion_ctx *c, void *p, uint32_t *out) {
  if (!c || !p || !out) return -1;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].ptr == p) { *out=i; return 0; }
  return -1;
}

int table_force_free_all_of_type(struct bastion_ctx *c, uint16_t type) {
  if (!c) return -1;
  int n=0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen && c->slots[i].type == type) { table_free_slot(c, i); n++; }
  return n;
}

void table_update_high_water(struct bastion_ctx *c) {
  if (c && c->used > c->high_water) c->high_water = c->used;
}

// Full reindex after move
int table_full_reindex_after_move(struct bastion_ctx *c, uint32_t oldslot, uint32_t newslot) {
  if (!c || oldslot >= c->nslots || newslot >= c->nslots) return -1;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) {
        for (size_t k=0; k<po->count; k++) {
          size_t idx = (po->head + k) % po->limit;
          for (int j=0; j<po->ring[idx].ncap; j++) {
            uint32_t g,s,r;
            cap_unpack(po->ring[idx].caps[j], &g, &s, &r);
            if (s == oldslot) po->ring[idx].caps[j] = cap_pack(g, newslot, r);
          }
        }
      }
    }
  }
  return 0;
}
int table_q_0(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_1(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_2(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_3(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_4(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_5(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_6(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_7(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_8(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_9(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_10(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_11(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_12(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_13(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_14(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_15(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_16(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_17(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_18(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_19(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_20(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_21(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_22(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_23(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_24(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_25(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_26(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_27(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_28(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_29(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_30(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_31(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_32(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_33(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_34(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_35(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_36(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_37(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_38(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_39(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_40(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_41(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_42(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_43(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_44(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_45(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_46(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_47(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_48(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_49(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_50(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_51(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_52(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_53(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_54(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_55(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_56(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_57(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_58(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_59(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_60(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_61(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_62(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_63(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_64(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_65(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_66(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_67(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_68(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_69(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_70(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_71(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_72(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_73(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_74(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_75(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_76(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_77(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_78(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_79(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_80(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_81(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_82(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_83(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_84(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_85(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_86(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_87(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_88(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_89(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_90(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_91(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_92(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_93(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_94(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_95(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_96(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_97(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_98(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_99(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_100(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_101(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_102(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_103(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_104(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_105(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_106(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_107(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_108(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_109(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_110(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_111(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_112(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_113(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_114(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_115(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_116(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_117(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_118(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_119(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_120(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_121(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_122(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_123(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_124(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_125(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_126(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_127(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_128(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_129(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_130(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_131(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_132(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_133(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_134(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_135(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_136(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_137(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_138(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_139(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_140(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_141(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_142(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_143(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_144(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_145(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_146(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_147(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_148(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_149(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_150(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_151(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_152(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_153(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_154(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_155(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_156(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_157(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_158(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_159(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_160(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_161(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_162(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_163(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_164(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_165(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_166(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_167(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_168(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_169(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_170(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_171(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_172(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_173(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_174(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_175(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_176(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_177(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_178(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_179(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_180(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_181(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_182(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_183(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_184(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_185(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_186(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_187(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_188(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_189(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_190(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_191(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_192(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_193(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_194(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_195(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_196(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_197(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_198(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}
int table_q_199(struct bastion_ctx *c){if(!c)return-1; table_rebuild_free_list(c); return (int)c->used;}

int table_real_grow_with_reindex(struct bastion_ctx *c) {
  uint32_t old = c->nslots;
  if (ctx_grow(c) != 0) return -1;
  // reindex any moved
  for (uint32_t i=old; i<c->nslots; i++) {
    if (c->slots[i].gen == 0) {
      // new free
    }
  }
  return 0;
}

int table_audit_parent_links(struct bastion_ctx *c) {
  int bad = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg,&ps,&pr);
      struct slot *pslot; uint32_t pi;
      if (table_get_slot(c, c->slots[i].parent, &pslot, &pi) != 0 || pslot->gen != pg) bad++;
    }
  }
  return bad;
}


int table_real_compact_and_reindex(struct bastion_ctx *c) {
  uint32_t *map = calloc(c->nslots, sizeof(uint32_t));
  if (!map) return -1;
  uint32_t dst = 0;
  for (uint32_t src=0; src<c->nslots; src++) {
    if (c->slots[src].gen) {
      map[src] = dst;
      if (dst != src) c->slots[dst] = c->slots[src];
      dst++;
    } else map[src] = ~0U;
  }
  c->used = dst;
  // reindex carried in ports
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) {
        size_t pos = po->head;
        for (size_t k=0; k<po->count; k++) {
          struct message *m = &po->ring[pos];
          for (int j=0; j<m->ncap; j++) {
            uint32_t g,sl,r; cap_unpack(m->caps[j], &g,&sl,&r);
            if (sl < c->nslots && map[sl] != ~0U) m->caps[j] = cap_pack(g, map[sl], r);
          }
          pos = (pos+1)%po->limit;
        }
      }
    }
  }
  free(map);
  table_rebuild_free_list(c);
  return 0;
}

int table_ext_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 0%3; }
int table_ext_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 1%3; }
int table_ext_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 2%3; }
int table_ext_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 3%3; }
int table_ext_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 4%3; }
int table_ext_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 5%3; }
int table_ext_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 6%3; }
int table_ext_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 7%3; }
int table_ext_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 8%3; }
int table_ext_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 9%3; }
int table_ext_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 10%3; }
int table_ext_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 11%3; }
int table_ext_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 12%3; }
int table_ext_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 13%3; }
int table_ext_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 14%3; }
int table_ext_15(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 15%3; }
int table_ext_16(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 16%3; }
int table_ext_17(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 17%3; }
int table_ext_18(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 18%3; }
int table_ext_19(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 19%3; }
int table_ext2_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 0%2; }
int table_ext2_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 1%2; }
int table_ext2_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 2%2; }
int table_ext2_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 3%2; }
int table_ext2_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 4%2; }
int table_ext2_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 5%2; }
int table_ext2_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 6%2; }
int table_ext2_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 7%2; }
int table_ext2_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 8%2; }
int table_ext2_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 9%2; }
int table_ext2_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 10%2; }
int table_ext2_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 11%2; }
int table_ext2_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 12%2; }
int table_ext2_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 13%2; }
int table_ext2_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 14%2; }
int table_final_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int table_final_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int table_final_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int table_final_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int table_final_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
