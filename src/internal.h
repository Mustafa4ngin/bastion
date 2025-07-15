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
uint64_t cap_pack(uint32_t g, uint32_t s, uint32_t r);
void cap_unpack(bastion_cap_t cap, uint32_t *g, uint32_t *s, uint32_t *r);
int table_alloc_slot(struct bastion_ctx *c, uint16_t type, void *ptr, bastion_cleanup_fn fn, void *udata, bastion_cap_t *out);
int table_free_slot(struct bastion_ctx *c, uint32_t slot);
int table_bump_gen(struct bastion_ctx *c, uint32_t slot);
int table_get_slot(struct bastion_ctx *c, bastion_cap_t cap, struct slot **out_slot, uint32_t *out_slotidx);
void table_rebuild_free_list(struct bastion_ctx *c);
int table_count_free(struct bastion_ctx *c);
int ctx_fix_epochs_on_revoke(struct bastion_ctx *c);
int ctx_compute_frag(struct bastion_ctx *c);
int ctx_check_hazard_consistency(struct bastion_ctx *c);
int ctx_validate_all_live_slots(struct bastion_ctx *c);

/* hazard */
void hazard_acquire(bastion_ctx *ctx, bastion_cap_t cap);
void hazard_release(bastion_ctx *ctx, bastion_cap_t cap);
int hazard_full_scan(bastion_ctx *ctx);
int hazard_revalidate_after_growth(bastion_ctx *ctx);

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

/* table advanced */
int table_compact_with_map(struct bastion_ctx *c, uint32_t *old_to_new, uint32_t *new_nslots);
int table_alloc_with_parent(struct bastion_ctx *c, uint16_t type, void *ptr, bastion_cleanup_fn fn, void *udata, bastion_cap_t parent, bastion_cap_t *out);

/* lease */
int lease_init(struct bastion_ctx *c);
int lease_tick(struct bastion_ctx *c);

/* audit */
int audit_walk_slots(struct bastion_ctx *c);
int audit_check_epochs(struct bastion_ctx *c);
int audit_check_carried(struct bastion_ctx *c);
#endif
int ctx_grow_carried_pressure(struct bastion_ctx *c);
int ctx_enforce_leases(struct bastion_ctx *c);
int ctx_hazard_sweep_all(struct bastion_ctx *c);
