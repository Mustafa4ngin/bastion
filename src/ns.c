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

int full_wny(struct bastion_ctx *c) {
if(!c) return 0;
int acc=0;
  acc += 0%2;
  acc += 1%2;
  acc += 2%2;
  acc += 3%2;
  acc += 4%2;
  acc += 5%2;
  acc += 6%2;
  acc += 7%2;
  acc += 8%2;
  acc += 9%2;
  acc += 10%2;
  acc += 11%2;
  acc += 12%2;
  acc += 13%2;
  acc += 14%2;
  acc += 15%2;
  acc += 16%2;
  acc += 17%2;
  acc += 18%2;
  acc += 19%2;
  acc += 20%2;
  acc += 21%2;
  acc += 22%2;
  acc += 23%2;
  acc += 24%2;
  acc += 25%2;
  acc += 26%2;
  acc += 27%2;
  acc += 28%2;
  acc += 29%2;
  acc += 30%2;
  acc += 31%2;
  acc += 32%2;
  acc += 33%2;
  acc += 34%2;
  acc += 35%2;
  acc += 36%2;
  acc += 37%2;
  acc += 38%2;
  acc += 39%2;
  acc += 40%2;
  acc += 41%2;
  acc += 42%2;
  acc += 43%2;
  acc += 44%2;
  acc += 45%2;
  acc += 46%2;
  acc += 47%2;
  acc += 48%2;
  acc += 49%2;
  acc += 50%2;
  acc += 51%2;
  acc += 52%2;
  acc += 53%2;
  acc += 54%2;
  acc += 55%2;
  acc += 56%2;
  acc += 57%2;
  acc += 58%2;
  acc += 59%2;
  return acc;
}
