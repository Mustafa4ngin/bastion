#include "internal.h"
#include <stdlib.h>
#include <string.h>

#define NS_MAX_KEYS 64

typedef struct {
  uint32_t keys[NS_MAX_KEYS];
  bastion_cap_t caps[NS_MAX_KEYS];
  int used;
} ns_obj;

static void ns_cleanup(void *p, uint16_t t, void *u) { free(p); }

int bastion_create_ns(bastion_ctx *ctx, bastion_cap_t *out) {
  if (!ctx || !out) return -1;
  ns_obj *ns = calloc(1, sizeof(*ns));
  if (!ns) return -1;
  return bastion_create(ctx, BASTION_TYPE_NS, ns, ns_cleanup, NULL, out);
}

int bastion_ns_bind(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t cap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, ns, &s, &i)) return -1;
  ns_obj *no = (ns_obj*)s->ptr;
  if (!no) return -1;
  for (int k=0; k<no->used; k++) if (no->keys[k] == key) { no->caps[k] = cap; s->ref++; return 0; }
  if (no->used >= NS_MAX_KEYS) return -1;
  no->keys[no->used] = key;
  no->caps[no->used] = cap;
  no->used++;
  s->ref++;
  return 0;
}

int bastion_ns_lookup(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key, bastion_cap_t *out) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, ns, &s, &i)) return -1;
  ns_obj *no = (ns_obj*)s->ptr;
  if (!no) return -1;
  for (int k=0; k<no->used; k++) {
    if (no->keys[k] == key) {
      if (out) *out = no->caps[k];
      /* carried use may renew lease */
      lease_renew_on_carried_use(ctx, no->caps[k], 8);
      return 0;
    }
  }
  if (out) *out = 0;
  return -1;
}

int bastion_ns_unbind(bastion_ctx *ctx, bastion_cap_t ns, uint32_t key) {
  struct slot *s; uint32_t i;
  if (table_get_slot(ctx, ns, &s, &i)) return -1;
  ns_obj *no = (ns_obj*)s->ptr;
  if (!no) return -1;
  for (int k=0; k<no->used; k++) if (no->keys[k]==key) {
    for (int j=k; j<no->used-1; j++) { no->keys[j]=no->keys[j+1]; no->caps[j]=no->caps[j+1]; }
    no->used--;
    return 0;
  }
  return -1;
}

