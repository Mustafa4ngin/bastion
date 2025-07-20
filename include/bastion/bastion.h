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
#endif

int last_final_0(struct bastion_ctx *c); /* decl */
int last_final_1(struct bastion_ctx *c); /* decl */
int last_final_2(struct bastion_ctx *c); /* decl */
int last_final_3(struct bastion_ctx *c); /* decl */
int last_final_4(struct bastion_ctx *c); /* decl */
int last_final_5(struct bastion_ctx *c); /* decl */
int last_final_6(struct bastion_ctx *c); /* decl */
int last_final_7(struct bastion_ctx *c); /* decl */
int last_final_8(struct bastion_ctx *c); /* decl */
int last_final_9(struct bastion_ctx *c); /* decl */
int last_final_10(struct bastion_ctx *c); /* decl */
int last_final_11(struct bastion_ctx *c); /* decl */
int last_final_12(struct bastion_ctx *c); /* decl */
int last_final_13(struct bastion_ctx *c); /* decl */
int last_final_14(struct bastion_ctx *c); /* decl */
int last_final_15(struct bastion_ctx *c); /* decl */
int last_final_16(struct bastion_ctx *c); /* decl */
int last_final_17(struct bastion_ctx *c); /* decl */
int last_final_18(struct bastion_ctx *c); /* decl */
int last_final_19(struct bastion_ctx *c); /* decl */
int last_final_20(struct bastion_ctx *c); /* decl */
int last_final_21(struct bastion_ctx *c); /* decl */
int last_final_22(struct bastion_ctx *c); /* decl */
int last_final_23(struct bastion_ctx *c); /* decl */
int last_final_24(struct bastion_ctx *c); /* decl */
int last_final_25(struct bastion_ctx *c); /* decl */
int last_final_26(struct bastion_ctx *c); /* decl */
int last_final_27(struct bastion_ctx *c); /* decl */
int last_final_28(struct bastion_ctx *c); /* decl */
int last_final_29(struct bastion_ctx *c); /* decl */
