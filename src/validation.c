#include "internal.h"
#include <string.h>

int ctx_validate_all_live_slots(struct bastion_ctx *c) {
  if (!c) return 0;
  int bad = 0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen && !c->slots[i].ptr && c->slots[i].type != BASTION_TYPE_NS) bad++;
  return bad;
}

int ctx_check_hazard_consistency(struct bastion_ctx *c) {
  return hazard_full_scan(c);
}

int ctx_compute_frag(struct bastion_ctx *c) {
  if (!c || c->nslots==0) return 0;
  return (int)((100 * (c->nslots - c->used)) / c->nslots);
}

int ctx_full_slot_parent_lease_hazard_walk(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen) {
      if (c->slots[i].parent) issues += (c->slots[i].lease_epoch == 0 ? 1 : 0);
    }
  }
  issues += ctx_check_hazard_consistency(c);
  return issues;
}


