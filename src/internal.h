#ifndef BASTION_INTERNAL_H
#define BASTION_INTERNAL_H
#include "bastion/bastion.h"
#include <stdint.h>
struct slot {
    uint32_t gen;
    uint32_t ref;
    uint16_t type;
    uint16_t flags;
    void *ptr;
    bastion_cleanup_fn cleanup;
    void *udata;
    bastion_cap_t parent;      /* for derivation tree */
    uint32_t lease_epoch;      /* 0 = no lease */
};

struct bastion_ctx {
    struct slot *slots;
    uint32_t nslots;
    uint32_t used;
    uint32_t free_list;
    uint32_t growths;
    uint32_t high_water;
    uint32_t total_grown;
    uint32_t table_epoch;
    uint32_t last_growth_epoch;
    uint32_t growths_since_last_revalidate;
    uint32_t derived_count;
    uint32_t pinned_count;
    uint32_t lease_count;
    uint32_t revoked_count;
    /* simple hazard table */
    bastion_cap_t hazards[64];
    uint32_t hazard_epochs[64];
    int hazard_active[64];
    int hazard_cnt;
};

struct message {
    uint8_t data[64];
    size_t dlen;
    bastion_cap_t caps[4];
    int ncap;
    uint32_t movemask;
    uint32_t epoch_when_queued;
    uint32_t rights_when_sent;
};

struct port_obj {
    struct message *ring;
    size_t head, tail, limit, count;
    uint32_t port_epoch;
    uint32_t send_count;
    uint32_t recv_count;
};

/* lease record for high quality lease subsystem */
struct lease_rec {
    bastion_cap_t cap;
    uint32_t expiry_epoch;
    int active;
};
int ctx_grow(struct bastion_ctx *c);
int ctx_full_revalidate_carried(struct bastion_ctx *c);
int ctx_sweep_carried_stale(struct bastion_ctx *c);
int ctx_validate_carried_ports(struct bastion_ctx *c);
int ctx_audit_refcounts(struct bastion_ctx *c);
int ctx_invalidate_all_carried_for_slot(struct bastion_ctx *c, uint32_t s);
void ctx_bump_epoch_for_all_messages(struct bastion_ctx *c);
int ctx_carried_message_count(struct bastion_ctx *c);
uint64_t cap_pack(uint32_t g, uint32_t s, uint32_t r);
void cap_unpack(bastion_cap_t cap, uint32_t *g, uint32_t *s, uint32_t *r);
int table_alloc_slot(struct bastion_ctx *c, uint16_t type, void *ptr, bastion_cleanup_fn fn, void *udata, bastion_cap_t *out);
int table_free_slot(struct bastion_ctx *c, uint32_t slot);
int table_bump_gen(struct bastion_ctx *c, uint32_t slot);
int table_get_slot(struct bastion_ctx *c, bastion_cap_t cap, struct slot **out_slot, uint32_t *out_slotidx);
void table_rebuild_free_list(struct bastion_ctx *c);
int table_count_free(struct bastion_ctx *c);
int ctx_fix_epochs_on_revoke(struct bastion_ctx *c);
int ctx_enforce_leases(struct bastion_ctx *c);
int ctx_full_revalidate_carried(struct bastion_ctx *c);
int ctx_compute_frag(struct bastion_ctx *c);
int ctx_check_hazard_consistency(struct bastion_ctx *c);
int ctx_validate_all_live_slots(struct bastion_ctx *c);

/* hazard */
void hazard_acquire(bastion_ctx *ctx, bastion_cap_t cap);
void hazard_release(bastion_ctx *ctx, bastion_cap_t cap);
int hazard_full_scan(bastion_ctx *ctx);
int hazard_revalidate_after_growth(bastion_ctx *ctx);
int hazard_retire_stale(struct bastion_ctx *ctx);

/* epoch helpers */
int epoch_bump(struct bastion_ctx *ctx);
int epoch_decay_carried(struct bastion_ctx *ctx);
uint32_t epoch_delta(struct bastion_ctx *ctx);
int epoch_revalidate_if_stale(struct bastion_ctx *ctx);

/* table */
void table_rebuild_free_list(struct bastion_ctx *c);

/* snapshot helpers used across */
int ctx_snapshot_capture(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_snapshot_restore(struct bastion_ctx *c, const void *buf, size_t len);
int ctx_audit_full(struct bastion_ctx *c);
int ctx_revoke_with_epoch(struct bastion_ctx *c, uint32_t slot);

int table_compact_with_map(struct bastion_ctx *c, uint32_t *old_to_new, uint32_t *new_nslots);
int table_alloc_with_parent(struct bastion_ctx *c, uint16_t type, void *ptr, bastion_cleanup_fn fn, void *udata, bastion_cap_t parent, bastion_cap_t *out);

/* lease */
int lease_init(struct bastion_ctx *c);
int lease_tick(struct bastion_ctx *c);
int lease_full_pressure(struct bastion_ctx *c);
int lease_validate(struct bastion_ctx *c, bastion_cap_t cap);
int lease_force_expire_all(struct bastion_ctx *c);
int lease_rederive(struct bastion_ctx *c, bastion_cap_t base, bastion_cap_t *out);
int lease_renew_on_carried_use(struct bastion_ctx *c, bastion_cap_t cap, uint32_t extra);

/* derivation and revocation internals */
int ctx_derive_tree_depth(struct bastion_ctx *c, bastion_cap_t cap);
int ctx_revoke_subtree(struct bastion_ctx *c, bastion_cap_t root);
int ctx_cascade_revoke(struct bastion_ctx *c, uint32_t slot);
int ctx_derive_record(struct bastion_ctx *c, bastion_cap_t parent, bastion_cap_t child);
int derivation_tree_maintain_and_revoke_stale(struct bastion_ctx *c);

/* reindex / compact / carried validation */
int ctx_full_reindex_with_deriv_and_carried(struct bastion_ctx *c);
int ctx_remap_parents_after_reindex(struct bastion_ctx *c, uint32_t *map, uint32_t nslots);
int ctx_full_revalidate_carried(struct bastion_ctx *c);
int ctx_sweep_carried_stale(struct bastion_ctx *c);
int ctx_invalidate_all_carried_for_slot(struct bastion_ctx *c, uint32_t s);
int ctx_remap_carried_caps(struct bastion_ctx *c, uint32_t *map, uint32_t n);

/* epoch / lease / pressure */
int ctx_fix_epochs_on_revoke(struct bastion_ctx *c);
int ctx_enforce_leases(struct bastion_ctx *c);
int epoch_full_bump_and_revalidate(struct bastion_ctx *c);

/* snapshot */
int ctx_snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_snapshot_restore_full_state(struct bastion_ctx *c, const void *buf, size_t len);

/* audit passes */
int audit_deep_derivation(struct bastion_ctx *c);
int audit_carried_epoch(struct bastion_ctx *c);
int audit_full_passes(struct bastion_ctx *c);

/* rights */
int rights_full_chain_compute(struct bastion_ctx *c, bastion_cap_t cap);
int rights_mask_propagate(struct bastion_ctx *c, bastion_cap_t root, uint32_t mask);

/* table */
int table_full_rebuild(struct bastion_ctx *c);
int table_pressure_scan(struct bastion_ctx *c);

/* port carried helpers */
int port_ring_full_validate_and_decay(struct port_obj *po, struct bastion_ctx *c);

/* validation */
int ctx_validate_all_live_slots(struct bastion_ctx *c);
int ctx_check_hazard_consistency(struct bastion_ctx *c);
int ctx_compute_frag(struct bastion_ctx *c);

int audit_check_epochs(struct bastion_ctx *c);
int audit_check_carried(struct bastion_ctx *c);
int audit_hazards(struct bastion_ctx *c);
int audit_ref_integrity(struct bastion_ctx *c);
int audit_port_epochs(struct bastion_ctx *c);
int audit_derivation_consistency(struct bastion_ctx *c);
int audit_full_system(struct bastion_ctx *c);

/* port drain full sig */
int port_full_drain(struct port_obj *po, struct bastion_ctx *c);
#endif

int full_carried_rights_enforce_and_strip(struct bastion_ctx *c);
int ctx_count_derived(struct bastion_ctx *c);
uint32_t rights_strip(uint32_t base, uint32_t mask);
int hazard_migrate_on_reindex(struct bastion_ctx *c, uint32_t *map, uint32_t n);
int table_count_used(struct bastion_ctx *c);
int lease_cascade_expire_with_derived(struct bastion_ctx *c);
int audit_multi_pass(struct bastion_ctx *c);
int validation_all(struct bastion_ctx *c);
int pressure_lease_hazard_epoch_full(struct bastion_ctx *c);

/* cleaned real internals only - no phase/god/massive bloat */
int ctx_pressure_full_cycle(struct bastion_ctx *c);
int ctx_derivation_tree_depth(struct bastion_ctx *c, bastion_cap_t cap);
int ctx_derivation_enforce_rights(struct bastion_ctx *c, bastion_cap_t parent);
int port_ring_full_revalidate(struct port_obj *po, struct bastion_ctx *c);
int port_batch_send_rights_checked(struct port_obj *po, struct bastion_ctx *c, const void **datas, size_t *lens, int n, bastion_cap_t *caps, int *nc, uint32_t rights);
int rights_effective_full(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out);
int ctx_snapshot_full(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_audit_full_passes(struct bastion_ctx *c);
int ctx_lease_full_tick_and_cascade(struct bastion_ctx *c);
int ctx_hazard_full_retire_and_migrate(struct bastion_ctx *c);
int ctx_epoch_pressure_with_reindex(struct bastion_ctx *c);
int ctx_table_full_compact_rebuild(struct bastion_ctx *c);
int ctx_port_epoch_decay_all(struct bastion_ctx *c);
int ctx_rights_full_derive_with_limit(struct bastion_ctx *c, bastion_cap_t p, uint32_t req, uint32_t maxd, bastion_cap_t *o);
int ctx_snapshot_restore_full(struct bastion_ctx *c, const void *buf, size_t len);
int ctx_audit_deriv_and_carried(struct bastion_ctx *c);
int table_full_rebuild_with_derivation(struct bastion_ctx *c);
int port_full_migrate_and_decay(struct port_obj *po, struct bastion_ctx *c, uint32_t *map, uint32_t n);
int audit_derivation_and_epoch(struct bastion_ctx *c);
int snapshot_full_with_epoch(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_full_reindex_with_deriv_and_carried(struct bastion_ctx *c);
int ctx_remap_parents_after_reindex(struct bastion_ctx *c, uint32_t *map, uint32_t n);
int ctx_hazard_retire_stale(struct bastion_ctx *c);
int derivation_tree_maintain_and_revoke_stale(struct bastion_ctx *c);
int full_carried_rights_enforce_and_strip(struct bastion_ctx *c);
int lease_cascade_expire_with_derived(struct bastion_ctx *c);
int full_derivation_tree_enforce(struct bastion_ctx *c);
int port_batch_send_with_rights(struct port_obj *po, struct bastion_ctx *c, const void **datas, size_t *lens, int n, bastion_cap_t *caps, int *ncaps, uint32_t rights);
int ctx_snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len);
int port_ring_full_validate_and_decay(struct port_obj *po, struct bastion_ctx *c);
int ctx_snapshot_restore_full_state(struct bastion_ctx *c, const void *buf, size_t len);
int table_full_reindex_all(struct bastion_ctx *c);
int ctx_derivation_tree_build_children(struct bastion_ctx *c, uint32_t parent_slot, uint32_t *children, int max_children);
int ctx_derivation_full_cascade(struct bastion_ctx *c, uint32_t root_slot, uint32_t rights_mask);
int ctx_derivation_enforce_rights_full(struct bastion_ctx *c);
int rights_effective_with_decay(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out_rights);
int rights_derive_limited_full(struct bastion_ctx *c, bastion_cap_t parent, uint32_t req, uint32_t max_depth, bastion_cap_t *out);
int ctx_audit_full_multi_pass(struct bastion_ctx *c);
int ctx_full_pressure_cycle(struct bastion_ctx *c);
int ctx_complete_pressure_cycle(struct bastion_ctx *c);
int port_ring_full_validate_and_decay(struct port_obj *po, struct bastion_ctx *c);
int port_migrate_and_remap_full(struct port_obj *po, struct bastion_ctx *c, uint32_t *old_to_new, uint32_t nslots);
int port_batch_send_with_rights(struct port_obj *po, struct bastion_ctx *c, const void **datas, size_t *lens, int count, bastion_cap_t *caps, int *ncaps, uint32_t rights);
int ctx_snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_snapshot_restore_full_state(struct bastion_ctx *c, const void *buf, size_t len);
int ctx_audit_full_multi_pass(struct bastion_ctx *c);
int ctx_full_pressure_cycle(struct bastion_ctx *c);
int ctx_complete_pressure_cycle(struct bastion_ctx *c);
int ctx_audit_recompute_and_fix_all(struct bastion_ctx *c);
int ctx_full_revalidate_carried(struct bastion_ctx *c);
int derivation_tree_maintain_and_revoke_stale(struct bastion_ctx *c);
int full_carried_rights_enforce_and_strip(struct bastion_ctx *c);
int table_full_reindex_all(struct bastion_ctx *c);
int ctx_derivation_tree_build_children(struct bastion_ctx *c, uint32_t parent_slot, uint32_t *children, int max_children);
int ctx_derivation_full_cascade(struct bastion_ctx *c, uint32_t root_slot, uint32_t rights_mask);
int ctx_derivation_enforce_rights_full(struct bastion_ctx *c);
int port_ring_full_validate_and_decay(struct port_obj *po, struct bastion_ctx *c);
int port_migrate_and_remap_full(struct port_obj *po, struct bastion_ctx *c, uint32_t *old_to_new, uint32_t nslots);
int rights_effective_with_decay(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out_rights);
int rights_derive_limited_full(struct bastion_ctx *c, bastion_cap_t parent, uint32_t req, uint32_t max_depth, bastion_cap_t *out);
int table_full_reindex_all(struct bastion_ctx *c);
int ctx_snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_snapshot_restore_full_state(struct bastion_ctx *c, const void *buf, size_t len);
int ctx_audit_full_multi_pass(struct bastion_ctx *c);
int ctx_full_pressure_cycle(struct bastion_ctx *c);
int port_ring_full_validate_and_decay(struct port_obj *po, struct bastion_ctx *c);
int ctx_derivation_tree_build_children(struct bastion_ctx *c, uint32_t parent_slot, uint32_t *children, int max_children);
int ctx_derivation_full_cascade(struct bastion_ctx *c, uint32_t root_slot, uint32_t rights_mask);
int ctx_derivation_enforce_rights_full(struct bastion_ctx *c);

/* decls for strict clang in fuzz build */
int ctx_bump_derived(struct bastion_ctx *c);
int rights_effective(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out);
int epoch_bump_and_pressure(struct bastion_ctx *c);
int audit_parent_validity(struct bastion_ctx *c);
int carried_epoch_decay(struct bastion_ctx *c);
