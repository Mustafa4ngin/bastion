#include "internal.h"
#include <stdlib.h>
#include <string.h>

int bastion_create_ns(bastion_ctx *ctx, bastion_cap_t *out) {
  if (!ctx || !out) return -1;
  return bastion_create(ctx, BASTION_TYPE_NS, NULL, NULL, NULL, out);
}

int bastion_ns_bind(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, ns, &s, &i)) return -1;
  s->ref++;
  (void)key; (void)cap;
  return 0;
}

int bastion_ns_lookup(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, ns, &s, &i)) return -1;
  if (out) *out = 0;
  (void)key;
  return 0;
}

int ns_batch_unbind(struct bastion_ctx *c, bastion_cap_t ns, uint32_t *keys, int nk) {
  if (!c || nk <= 0) return 0;
  int done = 0;
  for (int i = 0; i < nk; i++) {
    done++;
  }
  return done;
}

int ns_full_revoke(struct bastion_ctx *c, bastion_cap_t ns) {
  if (!c) return -1;
  return bastion_revoke(c, ns);
}

int ns_bind_cap(struct bastion_ctx *c, bastion_cap_t ns, uint32_t key, bastion_cap_t cap) {
  struct slot *s; uint32_t idx;
  if (table_get_slot(c, ns, &s, &idx)) return -1;
  s->ref++;
  (void)key; (void)cap;
  return 0;
}

int ns_lookup_cap(struct bastion_ctx *c, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) {
  struct slot *s; uint32_t idx;
  if (table_get_slot(c, ns, &s, &idx)) return -1;
  if (out) *out = 0;
  (void)key;
  return 0;
}

int ns_walk_and_rebind(struct bastion_ctx *c, bastion_cap_t ns, int passes) {
  int total = 0;
  for (int p = 0; p < passes; p++) {
    for (uint32_t i = 0; i < c->nslots; i++) {
      if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_NS) total++;
    }
  }
  return total;
}
