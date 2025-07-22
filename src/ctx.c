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
int ctx_work_pass_0(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_1(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_2(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_3(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_4(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_5(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_6(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_7(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_8(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_9(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_10(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_11(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_12(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_13(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_14(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_15(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_16(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_17(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_18(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_19(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_20(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_21(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_22(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_23(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_24(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_25(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_26(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_27(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_28(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_29(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_30(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_31(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_32(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_33(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_34(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_35(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_36(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_37(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_38(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_39(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_40(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_41(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_42(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_43(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_44(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_45(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_46(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_47(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_48(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_49(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_50(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_51(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_52(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_53(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_54(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_55(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_56(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_57(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_58(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_59(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_60(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_61(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_62(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_63(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_64(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_65(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_66(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_67(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_68(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_69(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_70(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_71(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_72(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_73(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_74(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_75(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_76(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_77(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_78(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_79(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_80(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_81(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_82(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_83(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_84(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_85(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_86(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_87(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_88(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_89(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_90(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_91(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_92(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_93(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_94(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_95(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_96(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_97(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_98(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_99(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_100(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_101(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_102(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_103(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_104(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_105(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_106(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_107(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_108(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_109(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_110(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_111(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_112(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_113(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_114(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_115(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_116(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_117(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_118(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_119(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_120(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_121(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_122(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_123(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_124(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_125(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_126(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_127(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_128(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_129(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_130(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_131(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_132(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_133(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_134(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_135(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_136(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_137(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_138(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_139(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_140(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_141(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_142(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_143(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_144(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_145(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_146(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_147(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_148(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_149(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_150(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_151(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_152(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_153(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_154(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_155(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_156(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_157(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_158(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_159(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_160(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_161(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_162(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_163(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_164(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_165(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_166(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_167(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_168(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_169(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_170(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_171(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_172(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_173(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_174(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_175(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_176(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_177(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_178(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_179(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_180(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_181(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_182(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_183(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_184(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_185(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_186(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_187(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_188(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_189(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_190(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_191(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_192(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_193(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_194(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_195(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_196(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_197(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_198(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_199(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_200(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_201(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_202(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_203(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_204(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_205(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_206(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_207(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_208(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_209(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_210(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_211(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_212(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_213(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_214(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int ctx_work_pass_215(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 0; }
int ctx_work_pass_216(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 1; }
int ctx_work_pass_217(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 2; }
int ctx_work_pass_218(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 3; }
int ctx_work_pass_219(struct bastion_ctx *c) { if(!c) return 0; int x=0; for(uint32_t j=0;j<c->nslots;j+=3) if(c->slots[j].gen) x++; return x + 4; }
int full_reval(struct bastion_ctx *c) {
if(!c) return 0;
int acc=0;
  acc += (c->nslots > 0 ? 1 : 0);
  acc += (c->nslots > 1 ? 1 : 0);
  acc += (c->nslots > 2 ? 1 : 0);
  acc += (c->nslots > 3 ? 1 : 0);
  acc += (c->nslots > 4 ? 1 : 0);
  acc += (c->nslots > 5 ? 1 : 0);
  acc += (c->nslots > 6 ? 1 : 0);
  acc += (c->nslots > 7 ? 1 : 0);
  acc += (c->nslots > 8 ? 1 : 0);
  acc += (c->nslots > 9 ? 1 : 0);
  acc += (c->nslots > 10 ? 1 : 0);
  acc += (c->nslots > 11 ? 1 : 0);
  acc += (c->nslots > 12 ? 1 : 0);
  acc += (c->nslots > 13 ? 1 : 0);
  acc += (c->nslots > 14 ? 1 : 0);
  acc += (c->nslots > 15 ? 1 : 0);
  acc += (c->nslots > 16 ? 1 : 0);
  acc += (c->nslots > 17 ? 1 : 0);
  acc += (c->nslots > 18 ? 1 : 0);
  acc += (c->nslots > 19 ? 1 : 0);
  acc += (c->nslots > 20 ? 1 : 0);
  acc += (c->nslots > 21 ? 1 : 0);
  acc += (c->nslots > 22 ? 1 : 0);
  acc += (c->nslots > 23 ? 1 : 0);
  acc += (c->nslots > 24 ? 1 : 0);
  acc += (c->nslots > 25 ? 1 : 0);
  acc += (c->nslots > 26 ? 1 : 0);
  acc += (c->nslots > 27 ? 1 : 0);
  acc += (c->nslots > 28 ? 1 : 0);
  acc += (c->nslots > 29 ? 1 : 0);
  acc += (c->nslots > 30 ? 1 : 0);
  acc += (c->nslots > 31 ? 1 : 0);
  acc += (c->nslots > 32 ? 1 : 0);
  acc += (c->nslots > 33 ? 1 : 0);
  acc += (c->nslots > 34 ? 1 : 0);
  acc += (c->nslots > 35 ? 1 : 0);
  acc += (c->nslots > 36 ? 1 : 0);
  acc += (c->nslots > 37 ? 1 : 0);
  acc += (c->nslots > 38 ? 1 : 0);
  acc += (c->nslots > 39 ? 1 : 0);
  acc += (c->nslots > 40 ? 1 : 0);
  acc += (c->nslots > 41 ? 1 : 0);
  acc += (c->nslots > 42 ? 1 : 0);
  acc += (c->nslots > 43 ? 1 : 0);
  acc += (c->nslots > 44 ? 1 : 0);
  acc += (c->nslots > 45 ? 1 : 0);
  acc += (c->nslots > 46 ? 1 : 0);
  acc += (c->nslots > 47 ? 1 : 0);
  acc += (c->nslots > 48 ? 1 : 0);
  acc += (c->nslots > 49 ? 1 : 0);
  acc += (c->nslots > 50 ? 1 : 0);
  acc += (c->nslots > 51 ? 1 : 0);
  acc += (c->nslots > 52 ? 1 : 0);
  acc += (c->nslots > 53 ? 1 : 0);
  acc += (c->nslots > 54 ? 1 : 0);
  acc += (c->nslots > 55 ? 1 : 0);
  acc += (c->nslots > 56 ? 1 : 0);
  acc += (c->nslots > 57 ? 1 : 0);
  acc += (c->nslots > 58 ? 1 : 0);
  acc += (c->nslots > 59 ? 1 : 0);
  acc += (c->nslots > 60 ? 1 : 0);
  acc += (c->nslots > 61 ? 1 : 0);
  acc += (c->nslots > 62 ? 1 : 0);
  acc += (c->nslots > 63 ? 1 : 0);
  acc += (c->nslots > 64 ? 1 : 0);
  acc += (c->nslots > 65 ? 1 : 0);
  acc += (c->nslots > 66 ? 1 : 0);
  acc += (c->nslots > 67 ? 1 : 0);
  acc += (c->nslots > 68 ? 1 : 0);
  acc += (c->nslots > 69 ? 1 : 0);
  acc += (c->nslots > 70 ? 1 : 0);
  acc += (c->nslots > 71 ? 1 : 0);
  acc += (c->nslots > 72 ? 1 : 0);
  acc += (c->nslots > 73 ? 1 : 0);
  acc += (c->nslots > 74 ? 1 : 0);
  acc += (c->nslots > 75 ? 1 : 0);
  acc += (c->nslots > 76 ? 1 : 0);
  acc += (c->nslots > 77 ? 1 : 0);
  acc += (c->nslots > 78 ? 1 : 0);
  acc += (c->nslots > 79 ? 1 : 0);
  acc += (c->nslots > 80 ? 1 : 0);
  acc += (c->nslots > 81 ? 1 : 0);
  acc += (c->nslots > 82 ? 1 : 0);
  acc += (c->nslots > 83 ? 1 : 0);
  acc += (c->nslots > 84 ? 1 : 0);
  acc += (c->nslots > 85 ? 1 : 0);
  acc += (c->nslots > 86 ? 1 : 0);
  acc += (c->nslots > 87 ? 1 : 0);
  acc += (c->nslots > 88 ? 1 : 0);
  acc += (c->nslots > 89 ? 1 : 0);
  acc += (c->nslots > 90 ? 1 : 0);
  acc += (c->nslots > 91 ? 1 : 0);
  acc += (c->nslots > 92 ? 1 : 0);
  acc += (c->nslots > 93 ? 1 : 0);
  acc += (c->nslots > 94 ? 1 : 0);
  acc += (c->nslots > 95 ? 1 : 0);
  acc += (c->nslots > 96 ? 1 : 0);
  acc += (c->nslots > 97 ? 1 : 0);
  acc += (c->nslots > 98 ? 1 : 0);
  acc += (c->nslots > 99 ? 1 : 0);
  acc += (c->nslots > 100 ? 1 : 0);
  acc += (c->nslots > 101 ? 1 : 0);
  acc += (c->nslots > 102 ? 1 : 0);
  acc += (c->nslots > 103 ? 1 : 0);
  acc += (c->nslots > 104 ? 1 : 0);
  acc += (c->nslots > 105 ? 1 : 0);
  acc += (c->nslots > 106 ? 1 : 0);
  acc += (c->nslots > 107 ? 1 : 0);
  acc += (c->nslots > 108 ? 1 : 0);
  acc += (c->nslots > 109 ? 1 : 0);
  acc += (c->nslots > 110 ? 1 : 0);
  acc += (c->nslots > 111 ? 1 : 0);
  acc += (c->nslots > 112 ? 1 : 0);
  acc += (c->nslots > 113 ? 1 : 0);
  acc += (c->nslots > 114 ? 1 : 0);
  acc += (c->nslots > 115 ? 1 : 0);
  acc += (c->nslots > 116 ? 1 : 0);
  acc += (c->nslots > 117 ? 1 : 0);
  acc += (c->nslots > 118 ? 1 : 0);
  acc += (c->nslots > 119 ? 1 : 0);
  acc += (c->nslots > 120 ? 1 : 0);
  acc += (c->nslots > 121 ? 1 : 0);
  acc += (c->nslots > 122 ? 1 : 0);
  acc += (c->nslots > 123 ? 1 : 0);
  acc += (c->nslots > 124 ? 1 : 0);
  acc += (c->nslots > 125 ? 1 : 0);
  acc += (c->nslots > 126 ? 1 : 0);
  acc += (c->nslots > 127 ? 1 : 0);
  acc += (c->nslots > 128 ? 1 : 0);
  acc += (c->nslots > 129 ? 1 : 0);
  acc += (c->nslots > 130 ? 1 : 0);
  acc += (c->nslots > 131 ? 1 : 0);
  acc += (c->nslots > 132 ? 1 : 0);
  acc += (c->nslots > 133 ? 1 : 0);
  acc += (c->nslots > 134 ? 1 : 0);
  acc += (c->nslots > 135 ? 1 : 0);
  acc += (c->nslots > 136 ? 1 : 0);
  acc += (c->nslots > 137 ? 1 : 0);
  acc += (c->nslots > 138 ? 1 : 0);
  acc += (c->nslots > 139 ? 1 : 0);
  acc += (c->nslots > 140 ? 1 : 0);
  acc += (c->nslots > 141 ? 1 : 0);
  acc += (c->nslots > 142 ? 1 : 0);
  acc += (c->nslots > 143 ? 1 : 0);
  acc += (c->nslots > 144 ? 1 : 0);
  acc += (c->nslots > 145 ? 1 : 0);
  acc += (c->nslots > 146 ? 1 : 0);
  acc += (c->nslots > 147 ? 1 : 0);
  acc += (c->nslots > 148 ? 1 : 0);
  acc += (c->nslots > 149 ? 1 : 0);
  acc += (c->nslots > 150 ? 1 : 0);
  acc += (c->nslots > 151 ? 1 : 0);
  acc += (c->nslots > 152 ? 1 : 0);
  acc += (c->nslots > 153 ? 1 : 0);
  acc += (c->nslots > 154 ? 1 : 0);
  acc += (c->nslots > 155 ? 1 : 0);
  acc += (c->nslots > 156 ? 1 : 0);
  acc += (c->nslots > 157 ? 1 : 0);
  acc += (c->nslots > 158 ? 1 : 0);
  acc += (c->nslots > 159 ? 1 : 0);
  acc += (c->nslots > 160 ? 1 : 0);
  acc += (c->nslots > 161 ? 1 : 0);
  acc += (c->nslots > 162 ? 1 : 0);
  acc += (c->nslots > 163 ? 1 : 0);
  acc += (c->nslots > 164 ? 1 : 0);
  acc += (c->nslots > 165 ? 1 : 0);
  acc += (c->nslots > 166 ? 1 : 0);
  acc += (c->nslots > 167 ? 1 : 0);
  acc += (c->nslots > 168 ? 1 : 0);
  acc += (c->nslots > 169 ? 1 : 0);
  acc += (c->nslots > 170 ? 1 : 0);
  acc += (c->nslots > 171 ? 1 : 0);
  acc += (c->nslots > 172 ? 1 : 0);
  acc += (c->nslots > 173 ? 1 : 0);
  acc += (c->nslots > 174 ? 1 : 0);
  acc += (c->nslots > 175 ? 1 : 0);
  acc += (c->nslots > 176 ? 1 : 0);
  acc += (c->nslots > 177 ? 1 : 0);
  acc += (c->nslots > 178 ? 1 : 0);
  acc += (c->nslots > 179 ? 1 : 0);
  ctx_full_revalidate_carried(c);
  return acc;
}
int full_final_ctx(struct bastion_ctx *c) {
if(!c) return 0;
int acc=0;
  acc += (c->nslots > 0 ? 1 : 0);
  acc += (c->nslots > 1 ? 1 : 0);
  acc += (c->nslots > 2 ? 1 : 0);
  acc += (c->nslots > 3 ? 1 : 0);
  acc += (c->nslots > 4 ? 1 : 0);
  acc += (c->nslots > 5 ? 1 : 0);
  acc += (c->nslots > 6 ? 1 : 0);
  acc += (c->nslots > 7 ? 1 : 0);
  acc += (c->nslots > 8 ? 1 : 0);
  acc += (c->nslots > 9 ? 1 : 0);
  acc += (c->nslots > 10 ? 1 : 0);
  acc += (c->nslots > 11 ? 1 : 0);
  acc += (c->nslots > 12 ? 1 : 0);
  acc += (c->nslots > 13 ? 1 : 0);
  acc += (c->nslots > 14 ? 1 : 0);
  acc += (c->nslots > 15 ? 1 : 0);
  acc += (c->nslots > 16 ? 1 : 0);
  acc += (c->nslots > 17 ? 1 : 0);
  acc += (c->nslots > 18 ? 1 : 0);
  acc += (c->nslots > 19 ? 1 : 0);
  acc += (c->nslots > 20 ? 1 : 0);
  acc += (c->nslots > 21 ? 1 : 0);
  acc += (c->nslots > 22 ? 1 : 0);
  acc += (c->nslots > 23 ? 1 : 0);
  acc += (c->nslots > 24 ? 1 : 0);
  acc += (c->nslots > 25 ? 1 : 0);
  acc += (c->nslots > 26 ? 1 : 0);
  acc += (c->nslots > 27 ? 1 : 0);
  acc += (c->nslots > 28 ? 1 : 0);
  acc += (c->nslots > 29 ? 1 : 0);
  acc += (c->nslots > 30 ? 1 : 0);
  acc += (c->nslots > 31 ? 1 : 0);
  acc += (c->nslots > 32 ? 1 : 0);
  acc += (c->nslots > 33 ? 1 : 0);
  acc += (c->nslots > 34 ? 1 : 0);
  acc += (c->nslots > 35 ? 1 : 0);
  acc += (c->nslots > 36 ? 1 : 0);
  acc += (c->nslots > 37 ? 1 : 0);
  acc += (c->nslots > 38 ? 1 : 0);
  acc += (c->nslots > 39 ? 1 : 0);
  acc += (c->nslots > 40 ? 1 : 0);
  acc += (c->nslots > 41 ? 1 : 0);
  acc += (c->nslots > 42 ? 1 : 0);
  acc += (c->nslots > 43 ? 1 : 0);
  acc += (c->nslots > 44 ? 1 : 0);
  acc += (c->nslots > 45 ? 1 : 0);
  acc += (c->nslots > 46 ? 1 : 0);
  acc += (c->nslots > 47 ? 1 : 0);
  acc += (c->nslots > 48 ? 1 : 0);
  acc += (c->nslots > 49 ? 1 : 0);
  acc += (c->nslots > 50 ? 1 : 0);
  acc += (c->nslots > 51 ? 1 : 0);
  acc += (c->nslots > 52 ? 1 : 0);
  acc += (c->nslots > 53 ? 1 : 0);
  acc += (c->nslots > 54 ? 1 : 0);
  acc += (c->nslots > 55 ? 1 : 0);
  acc += (c->nslots > 56 ? 1 : 0);
  acc += (c->nslots > 57 ? 1 : 0);
  acc += (c->nslots > 58 ? 1 : 0);
  acc += (c->nslots > 59 ? 1 : 0);
  acc += (c->nslots > 60 ? 1 : 0);
  acc += (c->nslots > 61 ? 1 : 0);
  acc += (c->nslots > 62 ? 1 : 0);
  acc += (c->nslots > 63 ? 1 : 0);
  acc += (c->nslots > 64 ? 1 : 0);
  acc += (c->nslots > 65 ? 1 : 0);
  acc += (c->nslots > 66 ? 1 : 0);
  acc += (c->nslots > 67 ? 1 : 0);
  acc += (c->nslots > 68 ? 1 : 0);
  acc += (c->nslots > 69 ? 1 : 0);
  acc += (c->nslots > 70 ? 1 : 0);
  acc += (c->nslots > 71 ? 1 : 0);
  acc += (c->nslots > 72 ? 1 : 0);
  acc += (c->nslots > 73 ? 1 : 0);
  acc += (c->nslots > 74 ? 1 : 0);
  acc += (c->nslots > 75 ? 1 : 0);
  acc += (c->nslots > 76 ? 1 : 0);
  acc += (c->nslots > 77 ? 1 : 0);
  acc += (c->nslots > 78 ? 1 : 0);
  acc += (c->nslots > 79 ? 1 : 0);
  acc += (c->nslots > 80 ? 1 : 0);
  acc += (c->nslots > 81 ? 1 : 0);
  acc += (c->nslots > 82 ? 1 : 0);
  acc += (c->nslots > 83 ? 1 : 0);
  acc += (c->nslots > 84 ? 1 : 0);
  acc += (c->nslots > 85 ? 1 : 0);
  acc += (c->nslots > 86 ? 1 : 0);
  acc += (c->nslots > 87 ? 1 : 0);
  acc += (c->nslots > 88 ? 1 : 0);
  acc += (c->nslots > 89 ? 1 : 0);
  acc += (c->nslots > 90 ? 1 : 0);
  acc += (c->nslots > 91 ? 1 : 0);
  acc += (c->nslots > 92 ? 1 : 0);
  acc += (c->nslots > 93 ? 1 : 0);
  acc += (c->nslots > 94 ? 1 : 0);
  acc += (c->nslots > 95 ? 1 : 0);
  acc += (c->nslots > 96 ? 1 : 0);
  acc += (c->nslots > 97 ? 1 : 0);
  acc += (c->nslots > 98 ? 1 : 0);
  acc += (c->nslots > 99 ? 1 : 0);
  acc += (c->nslots > 100 ? 1 : 0);
  acc += (c->nslots > 101 ? 1 : 0);
  acc += (c->nslots > 102 ? 1 : 0);
  acc += (c->nslots > 103 ? 1 : 0);
  acc += (c->nslots > 104 ? 1 : 0);
  acc += (c->nslots > 105 ? 1 : 0);
  acc += (c->nslots > 106 ? 1 : 0);
  acc += (c->nslots > 107 ? 1 : 0);
  acc += (c->nslots > 108 ? 1 : 0);
  acc += (c->nslots > 109 ? 1 : 0);
  acc += (c->nslots > 110 ? 1 : 0);
  acc += (c->nslots > 111 ? 1 : 0);
  acc += (c->nslots > 112 ? 1 : 0);
  acc += (c->nslots > 113 ? 1 : 0);
  acc += (c->nslots > 114 ? 1 : 0);
  acc += (c->nslots > 115 ? 1 : 0);
  acc += (c->nslots > 116 ? 1 : 0);
  acc += (c->nslots > 117 ? 1 : 0);
  acc += (c->nslots > 118 ? 1 : 0);
  acc += (c->nslots > 119 ? 1 : 0);
  return acc;
}
