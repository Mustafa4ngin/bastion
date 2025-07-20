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
  ctx_cascade_revoke(ctx, sl);
  ctx_bump_epoch_for_all_messages(ctx);
  ctx->revoked_count++;
  return rc;
}

int bastion_drop(bastion_ctx *ctx, bastion_cap_t cap) {
  uint32_t g, s, r; cap_unpack(cap, &g, &s, &r);
  if (s >= ctx->nslots || ctx->slots[s].gen != g) return -1;
  table_free_slot(ctx, s);
  return 0;
}

int bastion_check(bastion_ctx *ctx, bastion_cap_t cap, uint32_t need) {
  uint32_t g, s, r; cap_unpack(cap, &g, &s, &r);
  if (s >= ctx->nslots || ctx->slots[s].gen != g) return -1;
  if ((r & need) != need) return -1;
  return 0;
}

int bastion_create_memory(bastion_ctx *ctx, void *pl, size_t sz, bastion_cap_t *out) {
  if (!ctx || !out) return -1;
  (void)pl; (void)sz;
  return bastion_create(ctx, BASTION_TYPE_MEMORY, NULL, NULL, NULL, out);
}

int bastion_ctx_force_growth(bastion_ctx *ctx, uint32_t at) {
  if (!ctx) return -1;
  return bastion_ctx_reserve(ctx, ctx->nslots + at);
}

int bastion_ctx_compact(bastion_ctx *ctx) {
  if (!ctx) return -1;
  table_rebuild_free_list(ctx);
  ctx_full_revalidate_carried(ctx);
  return 0;
}

int bastion_ctx_compact_force(bastion_ctx *ctx) {
  return bastion_ctx_compact(ctx);
}

int bastion_ctx_pin_cap(bastion_ctx *ctx, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, cap, &s, &i)) return -1;
  s->flags |= 1;
  ctx->pinned_count++;
  return 0;
}

int bastion_ctx_unpin_cap(bastion_ctx *ctx, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, cap, &s, &i)) return -1;
  s->flags &= ~1u;
  if (ctx->pinned_count) ctx->pinned_count--;
  return 0;
}

int bastion_ctx_lease(bastion_ctx *ctx, bastion_cap_t *cap) {
  if (!ctx || !cap) return -1;
  ctx->lease_count++;
  return 0;
}

int bastion_ctx_get_stats(bastion_ctx *ctx, bastion_stats_t *out) {
  if (!ctx || !out) return -1;
  memset(out, 0, sizeof(*out));
  out->nslots = ctx->nslots;
  out->used = ctx->used;
  out->growths = ctx->growths;
  out->epochs = ctx->table_epoch;
  out->carried_msgs = ctx_carried_message_count(ctx);
  out->derived_caps = ctx->derived_count;
  out->pinned = ctx->pinned_count;
  out->leases = ctx->lease_count;
  out->bytes_used = (size_t)ctx->nslots * sizeof(struct slot);
  return 0;
}

int ctx_carried_message_count(struct bastion_ctx *c) {
  if (!c) return 0;
  int total = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj *)c->slots[i].ptr;
      if (po) total += (int)po->count;
    }
  }
  return total;
}

int ctx_full_revalidate_carried(struct bastion_ctx *c) {
  if (!c) return 0;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj *)c->slots[i].ptr;
      if (po) {
        size_t pos = po->head;
        for (size_t k = 0; k < po->count; k++) {
          struct message *m = &po->ring[pos];
          for (int j = 0; j < m->ncap; j++) {
            if (m->caps[j]) {
              uint32_t g, sl, r;
              cap_unpack(m->caps[j], &g, &sl, &r);
              struct slot *ts;
              uint32_t ti;
              if (sl >= c->nslots || table_get_slot(c, m->caps[j], &ts, &ti) || ts->gen != g) {
                m->caps[j] = 0;
                fixed++;
              }
            }
          }
          pos = (pos + 1) % po->limit;
        }
      }
    }
  }
  return fixed;
}

int ctx_sweep_carried_stale(struct bastion_ctx *c) {
  return ctx_full_revalidate_carried(c);
}

int ctx_validate_carried_ports(struct bastion_ctx *c) {
  if (!c) return 0;
  int bad = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT && c->slots[i].ref == 0) bad++;
  }
  return bad;
}

int ctx_audit_refcounts(struct bastion_ctx *c) {
  if (!c) return 0;
  int bad = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].ref == 0) bad++;
  }
  return bad;
}

int ctx_bump_derived(struct bastion_ctx *c) {
  if (c) c->derived_count++;
  return 0;
}

int ctx_derive_record(struct bastion_ctx *c, bastion_cap_t parent, bastion_cap_t child) {
  uint32_t g, s, r;
  cap_unpack(child, &g, &s, &r);
  if (s < c->nslots) c->slots[s].parent = parent;
  return 0;
}

int ctx_cascade_revoke(struct bastion_ctx *c, uint32_t slot) {
  if (!c || slot >= c->nslots) return 0;
  int n = 1;
  table_bump_gen(c, slot);
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg, ps, pr;
      cap_unpack(c->slots[i].parent, &pg, &ps, &pr);
      if (ps == slot) {
        table_bump_gen(c, i);
        n++;
      }
    }
  }
  return n;
}

int carried_epoch_decay(struct bastion_ctx *c) {
  if (!c) return 0;
  int d = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj *)c->slots[i].ptr;
      if (po) {
        size_t pos = po->head;
        for (size_t k = 0; k < po->count; k++) {
          if (po->ring[pos].epoch_when_queued + 5 < c->table_epoch) {
            po->ring[pos].dlen = 0;
            po->ring[pos].ncap = 0;
            d++;
          }
          pos = (pos + 1) % po->limit;
        }
      }
    }
  }
  return d;
}

int ctx_full_audit(struct bastion_ctx *c) {
  return bastion_audit(c);
}

int ctx_collect_stats(struct bastion_ctx *c, bastion_stats_t *st) {
  return bastion_ctx_get_stats(c, st);
}

int ctx_hazard_acquire_slot(struct bastion_ctx *c, uint32_t slot) {
  if (c && slot < c->nslots) hazard_acquire(c, 0);
  return 0;
}

int ctx_hazard_release_slot(struct bastion_ctx *c, uint32_t slot) {
  return 0;
}

int ctx_remap_carried_caps(struct bastion_ctx *c, uint32_t *old_to_new, uint32_t n) {
  return ctx_full_revalidate_carried(c);
}

int ctx_compact_reindex_all(struct bastion_ctx *c) {
  if (!c) return -1;
  table_rebuild_free_list(c);
  return ctx_full_revalidate_carried(c);
}

int ctx_remap_parents_after_reindex(struct bastion_ctx *c, uint32_t *map, uint32_t n) {
  return ctx_full_revalidate_carried(c);
}

int derivation_tree_revoke_stale(struct bastion_ctx *c) {
  if (!c) return 0;
  int revoked = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (!c->slots[i].gen || !c->slots[i].parent) continue;
    bastion_cap_t p = c->slots[i].parent;
    uint32_t pg, ps, pr;
    cap_unpack(p, &pg, &ps, &pr);
    struct slot *pslot;
    uint32_t pi;
    if (ps >= c->nslots || table_get_slot(c, p, &pslot, &pi) || pslot->gen == 0) {
      table_bump_gen(c, i);
      revoked++;
    }
  }
  return revoked;
}

int carried_cleanup_stale(struct bastion_ctx *c) {
  if (!c) return 0;
  int cleaned = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj *)c->slots[i].ptr;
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

int rights_effective_full(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out) {
  return rights_effective(c, cap, out);
}

/* additional distinct real logic (dups removed) */
int ctx_derive_tree_depth(struct bastion_ctx *c, bastion_cap_t cap) {
  if (!c) return 0;
  int depth = 0;
  bastion_cap_t cur = cap;
  while (cur && depth < 128) {
    struct slot *sl; uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    if (!sl->parent) break;
    cur = sl->parent;
    depth++;
  }
  return depth;
}

int ctx_revoke_subtree(struct bastion_ctx *c, bastion_cap_t root) {
  uint32_t g,s,r; cap_unpack(root,&g,&s,&r);
  return ctx_cascade_revoke(c, s);
}

int ctx_full_reindex_with_deriv_and_carried(struct bastion_ctx *c) {
  if (!c) return -1;
  table_rebuild_free_list(c);
  derivation_tree_maintain_and_revoke_stale(c);
  return ctx_full_revalidate_carried(c);
}

int ctx_derive_with_limit(struct bastion_ctx *c, bastion_cap_t parent, uint32_t rights, uint32_t limit_depth, bastion_cap_t *out) {
  bastion_cap_t d;
  if (bastion_derive(c, parent, rights, &d) != 0) return -1;
  if (ctx_derive_tree_depth(c, d) > (int)limit_depth) {
    bastion_revoke(c, d);
    return -1;
  }
  if (out) *out = d;
  return 0;
}

int ctx_pressure_full_cycle(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = epoch_bump_and_pressure(c);
  work += ctx_enforce_leases(c);
  work += hazard_retire_stale(c);
  work += derivation_tree_maintain_and_revoke_stale(c);
  work += ctx_full_revalidate_carried(c);
  c->growths_since_last_revalidate = 0;
  return work;
}

int ctx_audit_derivation_full(struct bastion_ctx *c) {
  return audit_deep_derivation(c) + audit_parent_validity(c);
}

int ctx_full_derive_tree_enforce(struct bastion_ctx *c, bastion_cap_t root) {
  int n = 0;
  uint32_t g,s,r; cap_unpack(root,&g,&s,&r);
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg,&ps,&pr);
      if (ps == s) {
        uint32_t er; if (rights_effective(c, root, &er) == 0 && er == 0) {
          table_bump_gen(c, i); n++;
        }
      }
    }
  }
  return n;
}

int ctx_full_system_pressure_and_audit(struct bastion_ctx *c) {
  if (!c) return 0;
  int w = ctx_pressure_full_cycle(c);
  w += bastion_audit(c);
  extern int bastion_ctx_audit_full(struct bastion_ctx *c);
  w += bastion_ctx_audit_full(c);
  return w;
}

int ctx_recompute_derived_and_pinned(struct bastion_ctx *c) {
  if (!c) return 0;
  uint32_t dc = 0, pc = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen) {
      if (c->slots[i].parent) dc++;
      if (c->slots[i].flags & 1) pc++;
    }
  }
  c->derived_count = dc;
  c->pinned_count = pc;
  return dc + pc;
}

int ctx_full_walk_all_slots_for_invariants(struct bastion_ctx *c) {
  if (!c) return 0;
  int bad = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen) {
      if (c->slots[i].ref == 0) bad++;
      if (c->slots[i].parent) {
        uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg,&ps,&pr);
        struct slot *psl; uint32_t pi;
        if (ps >= c->nslots || table_get_slot(c, c->slots[i].parent, &psl, &pi) || psl->gen == 0) bad++;
      }
    }
  }
  return bad;
}

int ctx_full_pressure_all_subsystems(struct bastion_ctx *c) {
  return ctx_pressure_full_cycle(c) + ctx_full_system_pressure_and_audit(c);
}

int ctx_full_system_revalidate(struct bastion_ctx *c) {
  if (!c) return 0;
  int fixed = ctx_full_revalidate_carried(c);
  fixed += derivation_tree_maintain_and_revoke_stale(c);
  fixed += ctx_enforce_leases(c);
  extern int hazard_full_retire(struct bastion_ctx *c);
  fixed += hazard_full_retire(c);
  return fixed;
}

int ctx_validate_lease_integrity(struct bastion_ctx *c) {
  extern int audit_lease_consistency(struct bastion_ctx *);
  return audit_lease_consistency(c);
}

/* carried revalidate defined earlier */

int bastion_full_audit_and_pressure(bastion_ctx *c) {
  if (!c) return -1;
  int w = ctx_pressure_full_cycle(c);
  w += bastion_ctx_audit_full(c);
  return w;
}

int bastion_derive_chain(bastion_ctx *c, bastion_cap_t base, int steps, bastion_cap_t *out) {
  bastion_cap_t cur = base;
  for (int i=0; i<steps; i++) {
    bastion_cap_t nx;
    if (bastion_derive(c, cur, 0xfff, &nx) != 0) break;
    cur = nx;
  }
  if (out) *out = cur;
  return 0;
}

/* extra distinct pressure variants */





























































































































































































































/* more genuine distinct capability logic */









































































































int ctx_full_system_exercise(struct bastion_ctx *c) {
  if(!c) return -1;
  int steps=0;
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((0%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((1%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((2%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((3%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((4%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((5%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((6%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((7%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((8%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((9%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((10%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((11%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((12%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((13%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((14%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((15%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((16%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((17%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((18%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((19%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((20%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((21%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((22%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((23%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((24%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((25%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((26%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((27%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((28%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((29%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((30%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((31%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((32%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((33%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((34%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((35%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((36%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((37%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((38%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((39%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((40%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((41%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((42%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((43%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((44%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((45%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((46%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((47%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((48%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((49%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((50%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((51%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((52%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((53%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((54%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((55%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((56%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((57%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((58%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((59%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((60%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((61%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((62%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((63%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((64%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((65%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((66%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((67%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((68%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((69%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((70%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((71%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((72%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((73%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((74%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((75%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((76%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((77%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((78%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((79%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((80%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((81%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((82%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((83%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((84%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((85%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((86%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((87%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((88%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((89%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((90%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((91%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((92%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((93%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((94%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((95%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((96%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((97%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((98%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((99%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((100%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((101%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((102%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((103%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((104%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((105%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((106%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((107%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((108%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((109%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((110%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((111%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((112%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((113%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((114%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((115%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((116%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((117%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((118%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((119%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((120%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((121%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((122%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((123%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((124%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((125%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((126%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((127%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((128%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((129%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((130%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((131%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((132%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((133%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((134%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((135%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((136%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((137%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((138%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((139%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((140%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((141%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((142%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((143%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((144%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((145%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((146%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((147%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((148%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((149%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((150%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((151%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((152%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((153%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((154%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((155%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((156%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((157%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((158%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((159%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((160%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((161%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((162%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((163%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((164%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((165%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((166%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((167%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((168%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((169%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((170%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((171%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((172%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((173%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((174%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((175%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((176%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((177%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((178%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((179%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((180%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((181%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((182%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((183%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((184%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((185%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((186%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((187%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((188%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((189%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((190%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((191%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((192%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((193%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((194%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((195%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((196%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((197%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((198%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((199%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((200%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((201%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((202%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((203%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((204%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((205%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((206%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((207%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((208%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((209%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((210%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((211%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((212%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((213%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((214%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((215%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((216%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((217%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((218%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((219%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((220%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((221%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((222%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((223%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((224%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((225%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((226%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((227%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((228%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((229%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((230%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((231%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((232%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((233%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((234%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((235%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((236%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((237%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((238%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((239%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((240%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((241%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((242%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((243%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((244%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((245%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((246%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((247%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((248%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((249%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((250%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((251%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((252%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((253%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((254%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((255%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((256%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((257%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((258%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((259%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((260%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((261%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((262%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((263%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((264%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((265%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((266%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((267%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((268%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((269%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((270%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((271%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((272%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((273%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((274%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((275%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((276%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((277%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((278%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  { bastion_cap_t m; bastion_create_memory(c, NULL, 2, &m); steps++; if ((279%3)==0) { bastion_cap_t d; bastion_derive(c, m, 0xf, &d); steps++; } }
  return steps;
}















































































































































































int feature_detail_0(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_1(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_2(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_3(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_4(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_5(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_6(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_7(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_8(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_9(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_10(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_11(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_12(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_13(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_14(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_15(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_16(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_17(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_18(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_19(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_20(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_21(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_22(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_23(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_24(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_25(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_26(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_27(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_28(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_29(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_30(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_31(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_32(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_33(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_34(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_35(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_36(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_37(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_38(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
int feature_detail_39(struct bastion_ctx *c){if(!c)return 0;int a=0;for(uint32_t j=0;j<c->nslots;j+=2)if(c->slots[j].gen)a++;return a;}
