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
int ctx_carried_message_count(struct bastion_ctx *c) {
  if (!c) return 0;
  int tot=0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen && c->slots[i].type==BASTION_TYPE_PORT) {
    struct port_obj *po = c->slots[i].ptr; if (po) tot += (int)po->count;
  }
  return tot;
}
