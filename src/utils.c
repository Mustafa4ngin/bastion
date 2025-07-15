#include "internal.h"
#include <string.h>
#include <stdlib.h>

int ctx_grow(struct bastion_ctx *c); /* forward for utils */

int ctx_count_derived(struct bastion_ctx *c) {
  if (!c) return 0;
  int d = 0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen && c->slots[i].parent) d++;
  return d;
}

int ctx_force_epoch_bump(struct bastion_ctx *c, uint32_t times) {
  if (!c) return 0;
  for (uint32_t i=0; i<times; i++) c->table_epoch++;
  return (int)times;
}

int ctx_compact_and_revalidate(struct bastion_ctx *c) {
  if (!c) return -1;
  table_rebuild_free_list(c);
  ctx_full_revalidate_carried(c);
  return 0;
}

uint32_t ctx_compute_high_water(struct bastion_ctx *c) {
  return c ? c->high_water : 0;
}


