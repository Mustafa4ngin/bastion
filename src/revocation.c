#include "internal.h"

int revocation_invalidate_carried(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t g, sl, r; cap_unpack(cap, &g, &sl, &r);
  return ctx_invalidate_all_carried_for_slot(c, sl);
}

int revocation_full_sweep(struct bastion_ctx *c) {
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) if (c->slots[i].gen) n += ctx_invalidate_all_carried_for_slot(c, i);
  return n;
}

int revocation_cascade_revoke(struct bastion_ctx *c, bastion_cap_t root) {
  return ctx_revoke_subtree(c, root);
}

int revocation_bump_and_sweep(struct bastion_ctx *c, bastion_cap_t cap) {
  int rc = bastion_revoke(c, cap);
  rc += ctx_sweep_carried_stale(c);
  return rc;
}

int revocation_epoch_deriv_full(struct bastion_ctx *c, bastion_cap_t cap) {
  int rc = revocation_invalidate_carried(c, cap);
  rc += ctx_full_derivation_and_rights_enforce(c, cap);
  rc += ctx_fix_epochs_on_revoke(c);
  return rc;
}
/* revocation subtree, full sweep, epoch bump cascade */
int revocation_subtree_and_pressure(struct bastion_ctx *c, bastion_cap_t root) {
  int rc = ctx_revoke_subtree(c, root);
  rc += ctx_pressure_full_cycle(c);
  return rc;
}
int revocation_full_sweep_and_reval(struct bastion_ctx *c) {
  int n = revocation_full_sweep(c);
  n += ctx_full_revalidate_carried(c);
  return n;
}

/*G4*/

































































































































