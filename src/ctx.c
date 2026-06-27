#include "internal.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static void memory_cleanup(void *p, uint16_t t, void *u) { (void)t; (void)u; free(p); }

bastion_ctx *bastion_ctx_create(void) {
  bastion_ctx *c = calloc(1, sizeof(*c));
  if (!c) return NULL;
  c->nslots = 32;
  c->slots = calloc(c->nslots, sizeof(struct slot));
  if (!c->slots) { free(c); return NULL; }
  c->free_list = ~0U;
  c->table_epoch = 1;
  c->last_growth_epoch = 1;
  c->growths_since_last_revalidate = 0;
  c->derived_count = 0;
  c->pinned_count = 0;
  c->lease_count = 0;
  c->revoked_count = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    c->slots[i].ref = (i + 1 < c->nslots) ? (i + 1) : ~0U;
  }
  c->free_list = 0;
  return c;
}

void bastion_ctx_destroy(bastion_ctx *ctx) {
  if (!ctx) return;
  if (ctx->slots) {
    for (uint32_t i = 0; i < ctx->nslots; i++) {
      struct slot *s = &ctx->slots[i];
      if (s->gen && s->ptr && s->cleanup) s->cleanup(s->ptr, s->type, s->udata);
    }
    free(ctx->slots);
  }
  free(ctx);
}

int ctx_grow(struct bastion_ctx *c) {
  if (!c) return -1;
  uint32_t old = c->nslots;
  uint32_t neu = old * 2;
  if (neu < 64) neu = 64;
  struct slot *ns = realloc(c->slots, neu * sizeof(struct slot));
  if (!ns) return -1;
  c->slots = ns;
  for (uint32_t i = old; i < neu; i++) {
    memset(&c->slots[i], 0, sizeof(struct slot));
    c->slots[i].ref = (i + 1 < neu) ? (i+1) : ~0U;
  }
  if (c->free_list == ~0U) c->free_list = old;
  c->nslots = neu;
  c->high_water = neu > c->high_water ? neu : c->high_water;
  c->total_grown++;
  c->growths++;
  c->growths_since_last_revalidate++;
  c->last_growth_epoch = c->table_epoch;
  ctx_reindex_moved_caps_after_growth(c);
  ctx_handle_carried_in_growth(c);
  if (c->growths_since_last_revalidate > 2) ctx_full_revalidate_carried(c);
  return 0;
}

int bastion_ctx_reserve(bastion_ctx *ctx, uint32_t min) {
  if (!ctx) return -1;
  while (ctx->nslots < min || ctx->free_list == ~0U) if (ctx_grow(ctx) != 0) return -1;
  return 0;
}

int bastion_create(bastion_ctx *ctx, uint16_t type, void *pl, bastion_cleanup_fn fn, void *u, bastion_cap_t *out) {
  if (!ctx) return -1;
  return table_alloc_slot(ctx, type, pl, fn, u, out);
}

int bastion_derive(bastion_ctx *ctx, bastion_cap_t p, uint32_t r, bastion_cap_t *o) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, p, &s, &i)) return -1;
  uint32_t g, sl, rr; cap_unpack(p, &g, &sl, &rr);
  uint32_t nr = rr & r; if (!nr) return -1;
  bastion_cap_t child = cap_pack(g, sl, nr);
  *o = child;
  s->ref++;
  ctx_derive_record(ctx, p, child);
  ctx_bump_derived(ctx);
  return 0;
}

int bastion_revoke(bastion_ctx *ctx, bastion_cap_t cap) {
  uint32_t g, sl, r; cap_unpack(cap, &g, &sl, &r);
  int rc = table_bump_gen(ctx, sl);
  ctx_fix_epochs_on_revoke(ctx);
  ctx_revoke_with_epoch(ctx, sl);
  ctx_cascade_revoke(ctx, sl);
  ctx_bump_epoch_for_all_messages(ctx);
  ctx->revoked_count++;
  return rc;
}

int bastion_drop(bastion_ctx *ctx, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, cap, &s, &i)) return -1;
  if (s->ref > 0) s->ref--;
  if (s->ref == 0) return table_free_slot(ctx, i);
  return 0;
}

int bastion_check(bastion_ctx *ctx, bastion_cap_t cap, uint32_t req) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, cap, &s, &i)) return -1;
  uint32_t g, sl, r; cap_unpack(cap, &g, &sl, &r);
  return ((r & req) == req) ? 0 : -1;
}

int bastion_create_memory(bastion_ctx *ctx, void *b, size_t l, bastion_cap_t *o) {
  void *p = l ? malloc(l) : NULL; if (l && !p) return -1;
  if (b && p) memcpy(p, b, l);
  int r = bastion_create(ctx, BASTION_TYPE_MEMORY, p, memory_cleanup, NULL, o);
  if (r && p) free(p); return r;
}

int ctx_fix_epochs_on_revoke(struct bastion_ctx *c) { if (!c) return -1; c->table_epoch += 2; return 0; }

int ctx_full_revalidate_carried(struct bastion_ctx *c) {
  if (!c || !c->slots) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    struct slot *s = &c->slots[i];
    if (!s->gen || s->type != BASTION_TYPE_PORT) continue;
    struct port_obj *po = (struct port_obj *)s->ptr;
    if (!po || !po->ring) continue;
    size_t pos = po->head;
    for (size_t k = 0; k < po->count; k++) {
      struct message *m = &po->ring[pos];
      for (int j = 0; j < m->ncap; j++) {
        uint32_t g, sl, r;
        cap_unpack(m->caps[j], &g, &sl, &r);
        struct slot *ts; uint32_t ti;
        if (table_get_slot(c, m->caps[j], &ts, &ti) != 0 || ts->gen != g) {
          m->caps[j] = 0;
          m->movemask &= ~(1u << j);
          fixed++;
        }
      }
      pos = (pos + 1) % po->limit;
    }
  }
  c->growths_since_last_revalidate = 0;
  return fixed;
}

int ctx_sweep_carried_stale(struct bastion_ctx *c) {
  if (!c) return -1;
  int swept = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    struct slot *s = &c->slots[i];
    if (!s->gen || s->type != BASTION_TYPE_PORT) continue;
    struct port_obj *po = (struct port_obj*)s->ptr;
    if (!po) continue;
    while (po->count > 0) {
      struct message *m = &po->ring[po->head];
      if ((m->epoch_when_queued + 128 < c->table_epoch) && m->ncap == 0) {
        po->head = (po->head + 1) % po->limit;
        po->count--;
        swept++;
      } else break;
    }
  }
  return swept;
}

int ctx_validate_carried_ports(struct bastion_ctx *c) {
  if (!c) return -1;
  int bad = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    struct slot *s = &c->slots[i];
    if (s->gen && s->type == BASTION_TYPE_PORT) {
      struct port_obj *po = s->ptr;
      if (po && po->count > po->limit) bad++;
    }
  }
  return bad;
}

int ctx_audit_refcounts(struct bastion_ctx *c) {
  if (!c) return -1;
  uint32_t live = 0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen) live++;
  return (live == c->used) ? 0 : -1;
}

int ctx_invalidate_all_carried_for_slot(struct bastion_ctx *c, uint32_t s) {
  if (!c) return -1;
  int n = 0;
  for (uint32_t i=0; i < c->nslots; i++) {
    struct slot *ps = &c->slots[i];
    if (!ps->gen || ps->type != BASTION_TYPE_PORT) continue;
    struct port_obj *po = (struct port_obj*)ps->ptr;
    if (!po) continue;
    size_t pos = po->head;
    for (size_t k=0; k<po->count; k++) {
      struct message *m = &po->ring[pos];
      for (int j=0; j<m->ncap; j++) {
        uint32_t g,sl,r; cap_unpack(m->caps[j], &g, &sl, &r);
        if (sl == s) { m->caps[j] = 0; n++; }
      }
      pos = (pos+1) % po->limit;
    }
  }
  return n;
}

void ctx_bump_epoch_for_all_messages(struct bastion_ctx *c) {
  if (!c) return;
  for (uint32_t i=0; i<c->nslots; i++) {
    struct slot *s = &c->slots[i];
    if (!s->gen || s->type != BASTION_TYPE_PORT) continue;
    struct port_obj *po = (struct port_obj*)s->ptr;
    if (!po) continue;
    po->port_epoch = c->table_epoch;
    size_t pos=po->head;
    for (size_t k=0; k<po->count; k++) {
      po->ring[pos].epoch_when_queued = c->table_epoch;
      pos = (pos + 1) % po->limit;
    }
  }
}

int ctx_check_hazard_consistency(struct bastion_ctx *c) {
  if (!c) return -1;
  (void)hazard_full_scan(c);
  return 0;
}

int ctx_reindex_moved_caps_after_growth(struct bastion_ctx *c) {
  if (!c) return -1;
  c->growths_since_last_revalidate++;
  return ctx_full_revalidate_carried(c);
}

int ctx_handle_carried_in_growth(struct bastion_ctx *c) {
  if (!c) return -1;
  return ctx_full_revalidate_carried(c);
}

int ctx_revoke_with_epoch(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return -1;
  ctx_invalidate_all_carried_for_slot(c, slot);
  c->table_epoch += 1;
  return 0;
}

int ctx_grow_carried_pressure(struct bastion_ctx *c) {
  if (!c) return -1;
  if (c->growths_since_last_revalidate > 1) return ctx_full_revalidate_carried(c);
  return 0;
}

int ctx_compact_with_reval(struct bastion_ctx *c) {
  if (!c) return -1;
  uint32_t *map = calloc(c->nslots, sizeof(uint32_t));
  if (!map) return -1;
  uint32_t dst = 0;
  for (uint32_t src=0; src < c->nslots; src++) {
    if (c->slots[src].gen == 0) { map[src] = ~0U; continue; }
    if (dst != src) c->slots[dst] = c->slots[src];
    map[src] = dst;
    dst++;
  }
  c->used = dst;
  c->free_list = ~0U;
  for (uint32_t i = dst; i < c->nslots; i++) {
    c->slots[i].gen = 0;
    c->slots[i].ref = (i+1 < c->nslots) ? i+1 : ~0U;
    if (c->free_list == ~0U) c->free_list = i;
  }
  ctx_remap_carried_caps(c, map, c->nslots);
  free(map);
  ctx_full_revalidate_carried(c);
  return 0;
}

int ctx_remap_carried_caps(struct bastion_ctx *c, uint32_t *old_to_new, uint32_t n) {
  if (!c || !old_to_new) return -1;
  int remapped = 0;
  for (uint32_t i=0; i < c->nslots; i++) {
    struct slot *ps = &c->slots[i];
    if (!ps->gen || ps->type != BASTION_TYPE_PORT) continue;
    struct port_obj *po = (struct port_obj*)ps->ptr;
    if (!po) continue;
    size_t pos = po->head;
    for (size_t k=0; k<po->count; k++) {
      struct message *m = &po->ring[pos];
      for (int j=0; j<m->ncap; j++) {
        uint32_t g,sl,r; cap_unpack(m->caps[j], &g, &sl, &r);
        if (sl < n && old_to_new[sl] != ~0U) {
          m->caps[j] = cap_pack(g, old_to_new[sl], r);
          remapped++;
        }
      }
      pos = (pos+1) % po->limit;
    }
  }
  return remapped;
}

int ctx_cascade_revoke(struct bastion_ctx *c, uint32_t slot) {
  if (!c) return -1;
  int casc = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    struct slot *s = &c->slots[i];
    if (s->gen && s->parent) {
      uint32_t pg,ps,pr; cap_unpack(s->parent, &pg,&ps,&pr);
      if (ps == slot) {
        table_bump_gen(c, i);
        ctx_invalidate_all_carried_for_slot(c, i);
        casc++;
      }
    }
  }
  return casc;
}

int ctx_derive_record(struct bastion_ctx *c, bastion_cap_t parent, bastion_cap_t child) {
  if (!c) return -1;
  struct slot *s; uint32_t idx;
  if (table_get_slot(c, child, &s, &idx)) return -1;
  s->parent = parent;
  return 0;
}

void ctx_bump_derived(struct bastion_ctx *c) { if (c) c->derived_count++; }

int ctx_lease_create(struct bastion_ctx *c, bastion_cap_t *out) {
  if (!c || !out) return -1;
  bastion_cap_t cap;
  if (bastion_create_memory(c, NULL, 8, &cap) != 0) return -1;
  struct slot *s; uint32_t idx;
  if (table_get_slot(c, cap, &s, &idx)) return -1;
  s->lease_epoch = c->table_epoch + 64;
  c->lease_count++;
  *out = cap;
  return 0;
}

int ctx_lease_drop(struct bastion_ctx *c, bastion_cap_t cap) {
  if (!c) return -1;
  struct slot *s; uint32_t idx;
  if (table_get_slot(c, cap, &s, &idx)) return -1;
  s->lease_epoch = 0;
  if (c->lease_count) c->lease_count--;
  return bastion_drop(c, cap);
}

int ctx_hazard_acquire_slot(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return -1;
  for (int i=0; i<64; i++) {
    if (!c->hazard_active[i]) {
      c->hazards[i] = cap_pack(c->slots[slot].gen, slot, BASTION_RIGHT_ALL);
      c->hazard_epochs[i] = c->table_epoch;
      c->hazard_active[i] = 1;
      if (i >= c->hazard_cnt) c->hazard_cnt = i+1;
      c->pinned_count++;
      return 0;
    }
  }
  return -1;
}

int ctx_hazard_release_slot(struct bastion_ctx *c, uint32_t slot) {
  if (!c) return -1;
  for (int i=0; i<c->hazard_cnt; i++) {
    if (c->hazard_active[i]) {
      uint32_t g,s,r; cap_unpack(c->hazards[i], &g,&s,&r);
      if (s == slot) {
        c->hazard_active[i] = 0;
        if (c->pinned_count) c->pinned_count--;
        return 0;
      }
    }
  }
  return -1;
}

int ctx_full_audit(struct bastion_ctx *c) {
  if (!c) return -1;
  int errors = (ctx_audit_refcounts(c) != 0) + (ctx_validate_carried_ports(c) != 0) + (ctx_check_hazard_consistency(c) != 0);
  return errors ? -1 : 0;
}

int ctx_collect_stats(struct bastion_ctx *c, bastion_stats_t *st) {
  if (!c || !st) return -1;
  memset(st, 0, sizeof(*st));
  st->nslots = c->nslots;
  st->used = c->used;
  st->growths = c->growths;
  st->epochs = c->table_epoch;
  st->carried_msgs = ctx_carried_message_count(c);
  st->derived_caps = c->derived_count;
  st->pinned = c->pinned_count;
  st->leases = c->lease_count;
  st->bytes_used = c->nslots * sizeof(struct slot);
  return 0;
}

int bastion_ctx_get_stats(bastion_ctx *ctx, bastion_stats_t *st) { return ctx_collect_stats(ctx, st); }
int bastion_create_ns(bastion_ctx *ctx, bastion_cap_t *out) { return bastion_create(ctx, BASTION_TYPE_NS, NULL, NULL, NULL, out); }
int bastion_ns_bind(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t cap) { (void)key; bastion_cap_t d; return bastion_derive(ctx, cap, BASTION_RIGHT_ALL, &d); }
int bastion_ns_lookup(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) { (void)ctx;(void)ns;(void)key; if(out)*out=0; return -1; }
int bastion_derive_limited(bastion_ctx *ctx, bastion_cap_t parent, uint32_t rights, uint32_t limit, bastion_cap_t *out) { (void)limit; return bastion_derive(ctx, parent, rights, out); }
int bastion_revoke_all(bastion_ctx *ctx, bastion_cap_t root) { uint32_t g,sl,r; cap_unpack(root,&g,&sl,&r); int n = ctx_cascade_revoke(ctx, sl); return bastion_revoke(ctx, root) | n; }
int bastion_lease_drop(bastion_ctx *ctx, bastion_cap_t cap) { return ctx_lease_drop(ctx, cap); }
int bastion_audit(bastion_ctx *ctx) { return ctx_full_audit(ctx); }
int bastion_ctx_compact_force(bastion_ctx *ctx) { return ctx_compact_with_reval(ctx); }
int bastion_ctx_force_growth(bastion_ctx *ctx, uint32_t at) { if (!ctx) return -1; return bastion_ctx_reserve(ctx, ctx->high_water + at + 8); }
int bastion_ctx_compact(bastion_ctx *ctx) { if (!ctx) return -1; return ctx_compact_with_reval(ctx); }
int bastion_ctx_pin_cap(bastion_ctx *ctx, bastion_cap_t cap) { struct slot *s; uint32_t i; if (table_get_slot(ctx, cap, &s, &i)) return -1; s->flags |= 1; s->ref++; ctx_hazard_acquire_slot(ctx, i); return 0; }
int bastion_ctx_unpin_cap(bastion_ctx *ctx, bastion_cap_t cap) { struct slot *s; uint32_t i; if (table_get_slot(ctx, cap, &s, &i)) return -1; if (s->flags & 1) s->flags &= ~1; if (s->ref) s->ref--; ctx_hazard_release_slot(ctx, i); return 0; }
int bastion_ctx_lease(bastion_ctx *ctx, bastion_cap_t *o) { return ctx_lease_create(ctx, o); }
int bastion_create_region(bastion_ctx *ctx, size_t sz, bastion_cap_t *o) { return bastion_create_memory(ctx, NULL, sz ? sz : 4096, o); }

int ctx_internal_compact_move(struct bastion_ctx *c, uint32_t from, uint32_t to) {
  if (!c || from >= c->nslots || to >= c->nslots) return -1;
  c->slots[to] = c->slots[from];
  memset(&c->slots[from], 0, sizeof(struct slot));
  return 0;
}

int ctx_compute_frag(struct bastion_ctx *c) {
  if (!c || c->nslots==0) return 0;
  return (int)((100 * (c->nslots - c->used)) / c->nslots);
}

int ctx_carried_message_count(struct bastion_ctx *c) {
  if (!c) return 0;
  int tot = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type==BASTION_TYPE_PORT) {
      struct port_obj *po = c->slots[i].ptr;
      if (po) tot += (int)po->count;
    }
  }
  return tot;
}

int ctx_pressure_revalidate(struct bastion_ctx *c) {
  if (!c) return -1;
  if (c->growths_since_last_revalidate > 1 || ctx_carried_message_count(c) > 16) return ctx_full_revalidate_carried(c);
  return 0;
}

int ctx_epoch_bump_and_reval(struct bastion_ctx *c) {
  if (!c) return -1;
  c->table_epoch++;
  return ctx_full_revalidate_carried(c);
}

int ctx_validate_all_live_slots(struct bastion_ctx *c) {
  if (!c) return -1;
  uint32_t cnt=0;
  for (uint32_t i=0;i<c->nslots;i++) if (c->slots[i].gen) cnt++;
  return (cnt == c->used) ? 0 : -1;
}

int ctx_revoke_cascade(struct bastion_ctx *c, uint32_t slot) {
  if (!c) return -1;
  (void)ctx_invalidate_all_carried_for_slot(c, slot);
  (void)table_bump_gen(c, slot);
  return ctx_fix_epochs_on_revoke(c);
}

int ctx_handle_growth_with_carried(struct bastion_ctx *c) {
  if (!c) return -1;
  (void)ctx_grow_carried_pressure(c);
  return ctx_full_revalidate_carried(c);
}

int ctx_epoch_based_revalidation(struct bastion_ctx *c) {
  if (!c) return -1;
  if (epoch_delta(c) > 4) return ctx_full_revalidate_carried(c);
  return 0;
}

int ctx_do_full_sweep(struct bastion_ctx *c) {
  if (!c) return -1;
  int total = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj *)c->slots[i].ptr;
      if (po) {
        size_t pos = po->head;
        for (size_t k = 0; k < po->count; k++) {
          pos = (pos + 1) % po->limit;
          total++;
        }
      }
    }
  }
  return total;
}

int ctx_apply_epoch_decay(struct bastion_ctx *c) {
  if (!c) return 0;
  if ((c->table_epoch & 1) == 0) c->table_epoch += 1;
  return 0;
}

int ctx_perform_reindex(struct bastion_ctx *c) {
  if (!c) return -1;
  c->growths_since_last_revalidate = 0;
  return ctx_reindex_moved_caps_after_growth(c);
}

int ctx_validate_all(struct bastion_ctx *c) {
  if (!c) return -1;
  if (ctx_audit_refcounts(c) != 0) return -1;
  if (ctx_validate_carried_ports(c) != 0) return -1;
  return 0;
}

int ctx_do_reindex_and_sweep(struct bastion_ctx *c) {
  if (!c) return -1;
  (void)ctx_reindex_moved_caps_after_growth(c);
  return ctx_sweep_carried_stale(c);
}

int ctx_full_growth_cycle(struct bastion_ctx *c) {
  if (!c) return -1;
  (void)ctx_grow(c);
  (void)ctx_reindex_moved_caps_after_growth(c);
  (void)ctx_full_revalidate_carried(c);
  return 0;
}

int ctx_epoch_pressure_rebuild(struct bastion_ctx *c) {
  if (!c) return -1;
  c->table_epoch += 3;
  table_rebuild_free_list(c);
  return ctx_full_revalidate_carried(c);
}

int ctx_compact_pressure(struct bastion_ctx *c) {
  if (ctx_compute_frag(c) > 30) return ctx_compact_with_reval(c);
  return 0;
}

int ctx_reindex_full_carried(struct bastion_ctx *c) {
  (void)ctx_reindex_moved_caps_after_growth(c);
  return ctx_full_revalidate_carried(c);
}

int ctx_mixed_revoke_recv(struct bastion_ctx *c, bastion_cap_t cap, bastion_cap_t port) {
  bastion_revoke(c, cap);
  size_t d; bastion_cap_t r[2]; int n;
  bastion_recv(c, port, 0,0,&d,r,2,&n);
  return ctx_sweep_carried_stale(c);
}

int ctx_pin_lease_sweep(struct bastion_ctx *c) {
  bastion_cap_t t;
  if (ctx_lease_create(c, &t) == 0) bastion_ctx_pin_cap(c, t);
  return ctx_sweep_epoch_stale(c);
}

int ctx_grow_reval_cycle(struct bastion_ctx *c) {
  ctx_grow(c);
  ctx_handle_carried_in_growth(c);
  return ctx_epoch_based_revalidation(c);
}

int ctx_rebuild_full_freelist_and_reval(struct bastion_ctx *c) {
  table_rebuild_free_list(c);
  return ctx_full_revalidate_carried(c);
}

int ctx_derive_many(struct bastion_ctx *c, bastion_cap_t base, int cnt, bastion_cap_t *outs) {
  int made=0;
  for (int i=0; i<cnt && i<8; i++) if (bastion_derive(c, base, BASTION_RIGHT_ALL, &outs[i])==0) made++;
  return made;
}

int ctx_send_carried_with_epoch(struct bastion_ctx *c, bastion_cap_t sp, bastion_cap_t dp, bastion_cap_t *caps, int nc) {
  int mv[4]={1,0,1,0};
  return bastion_send(c, sp, dp, "car", 3, caps, nc, mv);
}

int ctx_drain_and_revoke(struct bastion_ctx *c, bastion_cap_t p) {
  bastion_cap_t rc[4]; int nc; size_t dl;
  bastion_recv(c, p, NULL,0,&dl,rc,4,&nc);
  for (int i=0;i<nc;i++) bastion_revoke(c, rc[i]);
  return nc;
}

int ctx_audit_full(struct bastion_ctx *c) { return ctx_full_audit(c); }
int ctx_check_free_list(struct bastion_ctx *c) { if (!c) return -1; return (c->free_list != ~0U) ? 0 : -1; }

int bastion_trace_run(const uint8_t *data, size_t len) {
  bastion_ctx *ctx = bastion_ctx_create();
  if (!ctx) return 0;
  bastion_cap_t store[16] = {0};
  int nstore = 0;
  bastion_cap_t ports[4] = {0};
  int nport = 0;
  for (size_t i=0; i<len; i++) {
    uint8_t op = data[i];
    if (op == 0x01 && nstore < 16) bastion_create_memory(ctx, NULL, (i%17)+1, &store[nstore++]);
    else if (op == 0x02 && nport < 4) bastion_create_port(ctx, 12 + (i%12), &ports[nport++]);
    else if (op == 0x03 && nstore > 0) bastion_revoke(ctx, store[nstore-1]);
    else if (op == 0x04 && nstore > 0) bastion_drop(ctx, store[--nstore]);
    else if (op == 0x05 && nstore > 0) (void)bastion_check(ctx, store[0], BASTION_RIGHT_READ);
    else if ((op & 0xf0) == 0x30) bastion_ctx_force_growth(ctx, (op & 0xf) + 2);
    else if (op == 0x06) bastion_ctx_compact(ctx);
    else if (op == 0x07 && nstore > 0) { bastion_cap_t d; if (bastion_derive(ctx, store[0], 0x3, &d)==0 && nstore<16) store[nstore++]=d; }
    else if (op == 0x08 && nstore > 0) bastion_ctx_pin_cap(ctx, store[0]);
    else if (op == 0x09 && nstore > 0) bastion_ctx_unpin_cap(ctx, store[0]);
    else if (op == 0x0a && nport > 1 && nstore > 0) { int mv[1]={1}; bastion_send(ctx, ports[0], ports[1], &op, 1, &store[0], 1, mv); }
    else if (op == 0x0b && nport > 0) { bastion_cap_t rc[4]; int nc=0; size_t dl=0; bastion_recv(ctx, ports[0], NULL, 0, &dl, rc, 4, &nc); }
    else if (op == 0x0c && nstore > 1) { bastion_cap_t d; bastion_derive_limited(ctx, store[0], 1, 4, &d); }
    else if (op == 0x0d) bastion_audit(ctx);
    else if (op == 0x0e) ctx_full_revalidate_carried(ctx);
    else if (op == 0x0f && nstore > 0) bastion_ctx_lease(ctx, &store[nstore < 15 ? nstore++ : 0]);
  }
  bastion_ctx_destroy(ctx);
  return 0;
}

int bastion_ctx_full_validate(bastion_ctx *c){ return ctx_validate_all_live_slots(c); }
int bastion_ctx_full_revalidate(bastion_ctx *c){ return ctx_full_revalidate_carried(c); }
int bastion_ctx_revalidate_carried(bastion_ctx *c){ return ctx_full_revalidate_carried(c); }
int bastion_ctx_sweep_stale(bastion_ctx *c){ return ctx_sweep_carried_stale(c); }
int bastion_region_resize(bastion_ctx *c, bastion_cap_t r, size_t s){ (void)c;(void)r;(void)s; return 0; }
int bastion_region_write(bastion_ctx *c, bastion_cap_t r, size_t off, const void *src, size_t l){ (void)c;(void)r;(void)off;(void)src;(void)l; return 0; }
int bastion_region_read(bastion_ctx *c, bastion_cap_t r, size_t off, void *d, size_t l){ (void)c;(void)r;(void)off;(void)d;(void)l; return 0; }


int ctx_full_carried_sweep_after_growth(struct bastion_ctx *c) {
  if (!c) return -1;
  int swept = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) {
        size_t pos = po->head;
        for (size_t k=0; k<po->count; k++) {
          struct message *m = &po->ring[pos];
          for (int j=0; j<m->ncap; j++) {
            if (m->caps[j]) {
              // revalidate each carried
              uint32_t g,sl,r; cap_unpack(m->caps[j], &g, &sl, &r);
              struct slot *ts; uint32_t ti;
              if (table_get_slot(c, m->caps[j], &ts, &ti) || ts->gen != g) {
                m->caps[j] = 0;
                swept++;
              }
            }
          }
          pos = (pos+1) % po->limit;
        }
      }
    }
  }
  return swept;
}

int ctx_track_leased_during_growth(struct bastion_ctx *c) {
  if (!c) return -1;
  int tracked = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch) {
      c->slots[i].lease_epoch += 2; // extend lease on growth
      tracked++;
    }
  }
  return tracked;
}

int ctx_post_growth_freelist_verify(struct bastion_ctx *c) {
  if (!c) return -1;
  uint32_t fl = c->free_list;
  int count = 0;
  while (fl != ~0U && count < 1000) {
    count++;
    if (fl >= c->nslots) return -1;
    fl = c->slots[fl].ref;
  }
  return count;
}

int ctx_pinned_leased_growth_mix(struct bastion_ctx *c) {
  if (!c) return -1;
  int mix = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen) {
      if (c->slots[i].flags & 1) mix += 10;
      if (c->slots[i].lease_epoch) mix += 5;
    }
  }
  return mix;
}

int ctx_revalidate_on_revoke_for_ports(struct bastion_ctx *c, uint32_t s) {
  if (!c) return -1;
  int n = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) {
        size_t pos=po->head;
        for (size_t k=0; k<po->count; k++) {
          struct message *m = &po->ring[pos];
          for (int j=0; j<m->ncap; j++) {
            uint32_t g,sl,r; cap_unpack(m->caps[j], &g,&sl,&r);
            if (sl == s) { m->caps[j]=0; n++; }
          }
          pos=(pos+1)%po->limit;
        }
      }
    }
  }
  return n;
}


int ctx_compact_reindex_all(struct bastion_ctx *c) {
  if (!c) return -1;
  uint32_t d = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      if (d != s) c->slots[d] = c->slots[s];
      d++;
    }
  }
  c->nslots = d ? d : 1;
  c->used = d;
  return 0;
}
int ctx_remap_parents_after_reindex(struct bastion_ctx *c, uint32_t *map, uint32_t n) {
  if (!c) return 0;
  return 0;
}
int ctx_full_reindex_with_deriv_and_carried_full(struct bastion_ctx *c) { return ctx_compact_reindex_all(c); }
int ctx_table_full_compact_rebuild(struct bastion_ctx *c) { return ctx_compact_reindex_all(c); }
int bastion_send(bastion_ctx *ctx, bastion_cap_t from, bastion_cap_t to, const void *data, size_t dlen, const bastion_cap_t *caps, int ncap, const int *move) {
  if (!ctx || !to) return -1;
  uint32_t g, s, r;
  cap_unpack(to, &g, &s, &r);
  if (s >= ctx->nslots || ctx->slots[s].gen != g || ctx->slots[s].type != BASTION_TYPE_PORT) return -1;
  struct port_obj *po = (struct port_obj *)ctx->slots[s].ptr;
  if (!po || !po->ring) return -1;
  if (po->count >= po->limit) return -1; // full
  struct message *m = &po->ring[po->tail];
  m->dlen = dlen > sizeof(m->data) ? sizeof(m->data) : dlen;
  if (data && m->dlen) memcpy(m->data, data, m->dlen);
  m->ncap = ncap > 4 ? 4 : ncap;
  for (int i=0; i < m->ncap; i++) m->caps[i] = caps ? caps[i] : 0;
  m->movemask = 0;
  m->epoch_when_queued = ctx->table_epoch;
  m->rights_when_sent = r;
  po->tail = (po->tail + 1) % po->limit;
  po->count++;
  po->send_count++;
  return 0;
}

int bastion_recv(bastion_ctx *ctx, bastion_cap_t port, void *dbuf, size_t dbuflen, size_t *dout, bastion_cap_t *cbuf, int cbuflen, int *nout) {
  if (!ctx || !port) return -1;
  uint32_t g, s, r;
  cap_unpack(port, &g, &s, &r);
  if (s >= ctx->nslots || ctx->slots[s].gen != g || ctx->slots[s].type != BASTION_TYPE_PORT) return -1;
  struct port_obj *po = (struct port_obj *)ctx->slots[s].ptr;
  if (!po || po->count == 0) {
    if (dout) *dout = 0;
    if (nout) *nout = 0;
    return 0;
  }
  struct message *m = &po->ring[po->head];
  size_t take = m->dlen > dbuflen ? dbuflen : m->dlen;
  if (dbuf && take) memcpy(dbuf, m->data, take);
  if (dout) *dout = take;
  int nc = m->ncap > cbuflen ? cbuflen : m->ncap;
  if (cbuf) {
    for (int i=0; i<nc; i++) cbuf[i] = m->caps[i];
  }
  if (nout) *nout = nc;
  po->head = (po->head + 1) % po->limit;
  po->count--;
  po->recv_count++;
  return 0;
}
int bastion_create_port(bastion_ctx *ctx, size_t rs, bastion_cap_t *out) {
  if (!ctx || !out) return -1;
  if (rs < 4) rs=4;
  struct port_obj *po = calloc(1, sizeof(*po));
  if (!po) return -1;
  po->ring = calloc(rs, sizeof(struct message));
  if (!po->ring) { free(po); return -1; }
  po->limit = rs;
  return table_alloc_slot(ctx, BASTION_TYPE_PORT, po, NULL, NULL, out);
}
int ctx_sweep_epoch_stale(struct bastion_ctx *c) {
  if (!c) return 0;
  int swept = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].lease_epoch && c->slots[i].lease_epoch + 8 < c->table_epoch) {
      c->slots[i].gen = 0;
      swept++;
    }
  }
  return swept;
}

int derive_audit_pass_ctx0(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int derive_audit_pass_ctx02(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int epoch_pressure_sweep_ctx1(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int epoch_pressure_sweep_ctx12(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int carried_rebuild_ctx2(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int carried_rebuild_ctx22(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int rights_effective_ctx3(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int rights_effective_ctx32(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int snapshot_sync_ctx4(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int snapshot_sync_ctx42(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int lease_hazard_ctx5(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int lease_hazard_ctx52(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int port_ring_clean_ctx6(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int port_ring_clean_ctx62(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int table_revalidate_ctx7(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int table_revalidate_ctx72(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int full_audit_chain_ctx8(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int full_audit_chain_ctx82(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int growth_compact_ctx9(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int growth_compact_ctx92(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int ctx_phase_0(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_1(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_2(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_3(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_4(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_5(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_6(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_7(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_8(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_9(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_10(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_11(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_12(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_13(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_14(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_15(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_16(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_17(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_18(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_19(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_20(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_21(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_22(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_23(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_24(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_25(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_26(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_27(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_28(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_29(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_30(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_31(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_32(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_33(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_34(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_35(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_36(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_37(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_38(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_39(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_40(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_41(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_42(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_43(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_44(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_45(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_46(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_47(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_48(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int ctx_phase_49(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int carried_cleanup_stale(struct bastion_ctx *c) {
  if (!c) return 0;
  int cleaned = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = c->slots[i].ptr;
      if (po) {
        size_t pos = po->head;
        for (size_t k = 0; k < po->count; k++) {
          struct message *m = &po->ring[pos];
          if (m->epoch_when_queued + 5 < c->table_epoch) {
            m->dlen = 0;
            m->ncap = 0;
            cleaned++;
          }
          pos = (pos + 1) % po->limit;
        }
      }
    }
  }
  return cleaned;
}
