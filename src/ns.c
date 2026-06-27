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
  return 0;
}

int bastion_ns_lookup(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, ns, &s, &i)) return -1;
  if (out) *out = 0;
  return 0;
}
