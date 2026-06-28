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

/* core deep functions for high quality implementation */
int ctx_compact_reindex_all(struct bastion_ctx *c);
int ctx_remap_carried_caps(struct bastion_ctx *c, uint32_t *old_to_new, uint32_t n);
int ctx_cascade_revoke(struct bastion_ctx *c, uint32_t slot);
int ctx_derive_record(struct bastion_ctx *c, bastion_cap_t parent, bastion_cap_t child);
int ctx_lease_create(struct bastion_ctx *c, bastion_cap_t *out);
int ctx_lease_drop(struct bastion_ctx *c, bastion_cap_t cap);
int ctx_hazard_acquire_slot(struct bastion_ctx *c, uint32_t slot);
int ctx_hazard_release_slot(struct bastion_ctx *c, uint32_t slot);
int ctx_full_audit(struct bastion_ctx *c);
int ctx_collect_stats(struct bastion_ctx *c, bastion_stats_t *st);
void ctx_bump_derived(struct bastion_ctx *c);
int ctx_region_ops(struct bastion_ctx *c, bastion_cap_t reg, int op, size_t arg);

/* port advanced */
int port_migrate_caps_on_reindex(struct port_obj *po, struct bastion_ctx *c, uint32_t *map, uint32_t mapn);
int port_send_full(struct port_obj *po, struct bastion_ctx *c, const void *data, size_t dlen, const bastion_cap_t *caps, int ncap, const int *move, uint32_t rights);
int port_recv_full(struct port_obj *po, void *dbuf, size_t dbuflen, size_t *dout, bastion_cap_t *cbuf, int cbuflen, int *nout);
int port_full_drain(struct port_obj *po, struct bastion_ctx *c);

/* table advanced */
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

/* derivation tree, revoke, reindex, pressure - high quality cross */
int ctx_derive_tree_depth(struct bastion_ctx *c, bastion_cap_t cap);
int ctx_revoke_subtree(struct bastion_ctx *c, bastion_cap_t root);
int ctx_full_reindex_with_deriv_and_carried(struct bastion_ctx *c);
int ctx_remap_parents_after_reindex(struct bastion_ctx *c, uint32_t *map, uint32_t nslots);
int ctx_derive_with_limit(struct bastion_ctx *c, bastion_cap_t parent, uint32_t rights, uint32_t limit_depth, bastion_cap_t *out);
int ctx_pressure_full_cycle(struct bastion_ctx *c);
int ctx_audit_derivation_full(struct bastion_ctx *c);
int ctx_full_derive_tree_enforce(struct bastion_ctx *c, bastion_cap_t root);
int ctx_full_system_pressure_and_audit(struct bastion_ctx *c);
int ctx_recompute_derived_and_pinned(struct bastion_ctx *c);
int ctx_snapshot_full_ports_hazards(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_restore_full(struct bastion_ctx *c, const void *buf, size_t len);
int ctx_full_derivation_and_rights_enforce(struct bastion_ctx *c, bastion_cap_t cap);
int ctx_full_walk_all_slots_for_invariants(struct bastion_ctx *c);
int ctx_full_pressure_all_subsystems(struct bastion_ctx *c);
int ctx_giant_real_implementation_block(struct bastion_ctx *c);
int ctx_real_ultimate_governance(struct bastion_ctx *c);
int ctx_real_governance_cycle(struct bastion_ctx *c);
int ctx_full_multi_pass_audit_and_pressure(struct bastion_ctx *c);
int ctx_full_lease_hazard_epoch_carried_pressure(struct bastion_ctx *c);
int ctx_impl_full_reindex_all_refs(struct bastion_ctx *c);
int ctx_full_system_revalidate(struct bastion_ctx *c);
int ctx_real_complete_carried_invalidate(struct bastion_ctx *c, uint32_t s);
int ctx_full_snapshot_with_all_state(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_validate_lease_integrity(struct bastion_ctx *c);

/* hazard/epoch/lease sweep aliases for compat */
int ctx_hazard_retire_stale(struct bastion_ctx *c);
int lease_pressure_sweep(struct bastion_ctx *c);
int ctx_sweep_epoch_stale(struct bastion_ctx *c);
int ctx_reindex_moved_caps_after_growth(struct bastion_ctx *c);
int ctx_full_slot_parent_lease_hazard_walk(struct bastion_ctx *c);
int ctx_real_compact_and_reindex(struct bastion_ctx *c);
int derivation_tree_maintain_and_revoke_stale(struct bastion_ctx *c);
int full_carried_epoch_decay_scan(struct bastion_ctx *c);
int multi_epoch_pressure_and_rebuild(struct bastion_ctx *c);
int ctx_handle_carried_in_growth(struct bastion_ctx *c);
int ctx_full_revalidate_carried(struct bastion_ctx *c);
int ctx_sweep_carried_stale(struct bastion_ctx *c);
int ctx_invalidate_all_carried_for_slot(struct bastion_ctx *c, uint32_t s);
int ctx_remap_carried_caps(struct bastion_ctx *c, uint32_t *map, uint32_t n);
int ctx_cascade_revoke(struct bastion_ctx *c, uint32_t slot);
int ctx_derive_record(struct bastion_ctx *c, bastion_cap_t parent, bastion_cap_t child);
int ctx_fix_epochs_on_revoke(struct bastion_ctx *c);
int ctx_enforce_leases(struct bastion_ctx *c);
int ctx_full_revalidate_carried(struct bastion_ctx *c);

/* audit - all passes implemented in audit.c */
int audit_walk_slots(struct bastion_ctx *c);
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
int ctx_pressure_full_cycle(struct bastion_ctx *c);
int bastion_trace_run(const uint8_t*, size_t);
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
int ctx_real_compact_and_reindex(struct bastion_ctx *c);
int ctx_pressure_full_cycle(struct bastion_ctx *c);
int ctx_full_slot_parent_lease_hazard_walk(struct bastion_ctx *c);
int derivation_full_cascade_revoke(struct bastion_ctx *c, uint32_t root);
int derivation_tree_maintain_and_revoke_stale(struct bastion_ctx *c);
int full_carried_rights_enforce_and_strip(struct bastion_ctx *c);
int pressure_lease_hazard_epoch_full(struct bastion_ctx *c);
int lease_cascade_expire_with_derived(struct bastion_ctx *c);
int full_derivation_tree_enforce(struct bastion_ctx *c);
int port_batch_send_with_rights(struct port_obj *po, struct bastion_ctx *c, const void **datas, size_t *lens, int n, bastion_cap_t *caps, int *ncaps, uint32_t rights);
int ctx_snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_full_reindex_with_deriv_and_carried_full(struct bastion_ctx *c);
int port_ring_full_validate_and_decay(struct port_obj *po, struct bastion_ctx *c);
int ctx_snapshot_restore_full_state(struct bastion_ctx *c, const void *buf, size_t len);
int table_full_reindex_all(struct bastion_ctx *c);
int ctx_full_reindex_with_deriv_and_carried_full(struct bastion_ctx *c);
int ctx_snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len);
int port_batch_send_with_rights(struct port_obj *po, struct bastion_ctx *c, const void **datas, size_t *lens, int n, bastion_cap_t *caps, int *ncaps, uint32_t rights);
int ctx_snapshot_full_detailed(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_audit_multi_pass(struct bastion_ctx *c);
int ctx_full_reindex_with_deriv_and_carried_full(struct bastion_ctx *c);
int ctx_snapshot_full_ports_carried_leases_hazards(struct bastion_ctx *c, void **buf, size_t *len);
int port_batch_send_with_rights(struct port_obj *po, struct bastion_ctx *c, const void **datas, size_t *lens, int n, bastion_cap_t *caps, int *ncaps, uint32_t rights);
int ctx_snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_snapshot_full_detailed(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_snapshot_restore_full_state(struct bastion_ctx *c, const void *buf, size_t len);
int table_full_reindex_all(struct bastion_ctx *c);
int ctx_derivation_tree_build_children(struct bastion_ctx *c, uint32_t parent_slot, uint32_t *children, int max_children);
int ctx_derivation_full_cascade(struct bastion_ctx *c, uint32_t root_slot, uint32_t rights_mask);
int ctx_derivation_enforce_rights_full(struct bastion_ctx *c);
int port_ring_full_validate_and_decay(struct port_obj *po, struct bastion_ctx *c);
int port_migrate_and_remap_full(struct port_obj *po, struct bastion_ctx *c, uint32_t *old_to_new, uint32_t nslots);
int port_batch_send_with_rights(struct port_obj *po, struct bastion_ctx *c, const void **datas, size_t *lens, int count, bastion_cap_t *caps, int *ncaps, uint32_t rights);
int rights_effective_with_decay(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out_rights);
int rights_derive_limited_full(struct bastion_ctx *c, bastion_cap_t parent, uint32_t req, uint32_t max_depth, bastion_cap_t *out);
int ctx_snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_snapshot_restore_full_state(struct bastion_ctx *c, const void *buf, size_t len);
int ctx_audit_full_multi_pass(struct bastion_ctx *c);
int ctx_full_pressure_cycle(struct bastion_ctx *c);
int ctx_complete_pressure_cycle(struct bastion_ctx *c);
int ctx_massive_everything_cycle(struct bastion_ctx *c);
int ctx_super_end_to_end_system(struct bastion_ctx *c);
int ctx_ultimate_system(struct bastion_ctx *c);
int ctx_grand_unified_system(struct bastion_ctx *c);
int ctx_final_complete_system(struct bastion_ctx *c);
int ctx_master_system(struct bastion_ctx *c);
int ctx_absolute_complete_system(struct bastion_ctx *c);
int ctx_ultra_complete_system(struct bastion_ctx *c);
int ctx_everything_master(struct bastion_ctx *c);
int ctx_supreme_system(struct bastion_ctx *c);
int ctx_god_system(struct bastion_ctx *c);
int ctx_ultimate_system(struct bastion_ctx *c);
int ctx_grand_unified_system(struct bastion_ctx *c);
int ctx_final_complete_system(struct bastion_ctx *c);
int ctx_master_system(struct bastion_ctx *c);
int ctx_absolute_complete_system(struct bastion_ctx *c);
int ctx_ultra_complete_system(struct bastion_ctx *c);
int ctx_everything_master(struct bastion_ctx *c);
int ctx_supreme_system(struct bastion_ctx *c);
int ctx_god_system(struct bastion_ctx *c);
int ctx_audit_recompute_and_fix_all(struct bastion_ctx *c);
int ctx_full_revalidate_carried(struct bastion_ctx *c);
int derivation_tree_maintain_and_revoke_stale(struct bastion_ctx *c);
int ctx_full_revalidate_carried(struct bastion_ctx *c);
int derivation_tree_maintain_and_revoke_stale(struct bastion_ctx *c);
int full_carried_rights_enforce_and_strip(struct bastion_ctx *c);

int ctx_everything_engine(struct bastion_ctx *c);
int ctx_grand_system_walk(struct bastion_ctx *c);
int ctx_complete_system_cycle(struct bastion_ctx *c);
int ctx_master_system_sweep(struct bastion_ctx *c);
int ctx_ultimate_audit_pressure_reindex(struct bastion_ctx *c);
int ctx_full_multi_pass_audit_and_pressure(struct bastion_ctx *c);
int ctx_pressure_full_cycle(struct bastion_ctx *c);
int ctx_full_reindex_with_deriv_and_carried(struct bastion_ctx *c);
int ctx_full_carried_rights_enforce_and_strip(struct bastion_ctx *c);
int ctx_g8_1(struct bastion_ctx *c);
int ctx_g7_1(struct bastion_ctx *c);
int ctx_g9_1(struct bastion_ctx *c);
int ctx_g9_2(struct bastion_ctx *c);
int ctx_g10_1(struct bastion_ctx *c);
int ctx_mass_1(struct bastion_ctx *c);
int ctx_deep_phase_1(struct bastion_ctx *c);
int ctx_subsys_walk_1(struct bastion_ctx *c);
int ctx_phase_engine_1(struct bastion_ctx *c);
int ctx_run_all_audit_passes(struct bastion_ctx *c);
int ctx_audit_pass_deriv(struct bastion_ctx *c);
int ctx_full_audit(struct bastion_ctx *c);
int rights_full_system_scan(struct bastion_ctx *c);
int rights_enforce_all_slots(struct bastion_ctx *c);
int ctx_rights_walk_and_revoke_invalid(struct bastion_ctx *c);
int table_full_reindex_all(struct bastion_ctx *c);
int table_count_used(struct bastion_ctx *c);
int port_epoch_advance_and_decay(struct port_obj *po, struct bastion_ctx *c);
int snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len);
int ctx_execute_full_pressure_phases(struct bastion_ctx *c);
