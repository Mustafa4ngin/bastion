#ifndef BASTION_BASTION_H
#define BASTION_BASTION_H
#include <stddef.h>
#include <stdint.h>
typedef uint64_t bastion_cap_t;
#define BASTION_CAP_INVALID 0
#define BASTION_RIGHT_READ (1u<<0)
#define BASTION_RIGHT_WRITE (1u<<1)
#define BASTION_RIGHT_DELEGATE (1u<<3)
#define BASTION_RIGHT_ALL 0xfffu
typedef struct bastion_ctx bastion_ctx;
typedef void (*bastion_cleanup_fn)(void*,uint16_t,void*);
bastion_ctx *bastion_ctx_create(void);
void bastion_ctx_destroy(bastion_ctx*);
int bastion_create(bastion_ctx*,uint16_t,void*,bastion_cleanup_fn,void*,bastion_cap_t*);
int bastion_derive(bastion_ctx*,bastion_cap_t,uint32_t,bastion_cap_t*);
int bastion_revoke(bastion_ctx*,bastion_cap_t);
int bastion_drop(bastion_ctx*,bastion_cap_t);
int bastion_check(bastion_ctx*,bastion_cap_t,uint32_t);
int bastion_create_memory(bastion_ctx*,void*,size_t,bastion_cap_t*);
int bastion_create_port(bastion_ctx*,size_t,bastion_cap_t*);
int bastion_send(bastion_ctx*,bastion_cap_t,bastion_cap_t,const void*,size_t,const bastion_cap_t*,int,const int*);
int bastion_recv(bastion_ctx*,bastion_cap_t,void*,size_t,size_t*,bastion_cap_t*,int,int*);
int bastion_trace_run(const uint8_t*,size_t);
#define BASTION_TYPE_MEMORY 1
#define BASTION_TYPE_PORT 2
#define BASTION_TYPE_NS 3
#define BASTION_TYPE_REGION 4
int bastion_create_region(bastion_ctx*,size_t,bastion_cap_t*);
int bastion_ctx_force_growth(bastion_ctx*,uint32_t);
int bastion_ctx_compact(bastion_ctx*);
int bastion_ctx_pin_cap(bastion_ctx*,bastion_cap_t);
int bastion_ctx_unpin_cap(bastion_ctx*,bastion_cap_t);
int bastion_ctx_lease(bastion_ctx*,bastion_cap_t*);

typedef struct {
    uint32_t nslots;
    uint32_t used;
    uint32_t growths;
    uint32_t epochs;
    uint32_t carried_msgs;
    uint32_t derived_caps;
    uint32_t pinned;
    uint32_t leases;
    size_t bytes_used;
} bastion_stats_t;

int bastion_ctx_get_stats(bastion_ctx*, bastion_stats_t*);
int bastion_create_ns(bastion_ctx*, bastion_cap_t*);
int bastion_ns_bind(bastion_ctx*, bastion_cap_t ns, uint32_t key, bastion_cap_t cap);
int bastion_ns_lookup(bastion_ctx*, bastion_cap_t ns, uint32_t key, bastion_cap_t *out);
int bastion_derive_limited(bastion_ctx*, bastion_cap_t parent, uint32_t rights, uint32_t limit, bastion_cap_t *out);
int bastion_revoke_all(bastion_ctx*, bastion_cap_t root);
int bastion_region_resize(bastion_ctx*, bastion_cap_t, size_t);
int bastion_region_write(bastion_ctx*, bastion_cap_t, size_t, const void*, size_t);
int bastion_region_read(bastion_ctx*, bastion_cap_t, size_t, void*, size_t);
int bastion_lease_drop(bastion_ctx*, bastion_cap_t);
int bastion_audit(bastion_ctx*);
int bastion_ctx_compact_force(bastion_ctx*);
int bastion_full_audit_and_pressure(bastion_ctx*);
int bastion_derive_chain(bastion_ctx*, bastion_cap_t, int, bastion_cap_t*);
int bastion_ctx_audit_full(bastion_ctx*);
int bastion_lease_create(bastion_ctx *ctx, bastion_cap_t *out, uint32_t expiry);
int bastion_port_drain(bastion_ctx *ctx, bastion_cap_t port);
int bastion_table_reindex(bastion_ctx *ctx);
int bastion_snapshot_roundtrip(bastion_ctx *ctx);
#endif
