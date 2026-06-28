#include "internal.h"
#include <stdlib.h>
#include <string.h>

int bastion_ctx_verify(bastion_ctx *ctx) {
    if (!ctx) return -1;
    uint32_t live = 0;
    for (uint32_t i = 0; i < ctx->nslots; i++) {
        if (ctx->slots[i].gen != 0) live++;
    }
    return live == ctx->used ? 0 : -1;
}

int bastion_internal_validate_cap(bastion_cap_t cap) {
    uint32_t g, s, r;
    cap_unpack(cap, &g, &s, &r);
    return (r != 0) ? 0 : -1;
}

void bastion_debug_dump_ctx(bastion_ctx *ctx) {
    if (!ctx) return;
    // no-op in release, real impl would print
}

int bastion_ctx_check_invariants(bastion_ctx *ctx) {
    if (!ctx) return -1;
    if (ctx->used > ctx->nslots) return -1;
    return 0;
}
int util_cap_gen(bastion_cap_t c) { uint32_t g,s,r; cap_unpack(c,&g,&s,&r); return (int)g; }
int util_cap_slot(bastion_cap_t c) { uint32_t g,s,r; cap_unpack(c,&g,&s,&r); return (int)s; }
int util_rights_mask(uint32_t r) { return (int)(r & BASTION_RIGHT_ALL); }
int util_epoch_sane(uint32_t e) { return e > 0 && e < 0x80000000u ? 1 : 0; }
int util_real_cap_gen(bastion_cap_t cap) {
  uint32_t g,s,r; cap_unpack(cap, &g, &s, &r);
  return g;
}

int util_real_cap_rights(bastion_cap_t cap) {
  uint32_t g,s,r; cap_unpack(cap, &g, &s, &r);
  return r;
}

/* utils cap pack helpers and pressure cycle */
uint64_t cap_pack(uint32_t g, uint32_t s, uint32_t r) { return ((uint64_t)g<<32) | ((uint64_t)s<<16) | r; }
void cap_unpack(bastion_cap_t cap, uint32_t *g, uint32_t *s, uint32_t *r) {
  *g = (uint32_t)(cap >> 32); *s = (uint32_t)((cap >> 16) & 0xffff); *r = (uint32_t)(cap & 0xffff);
}
int utils_full_pressure_cycle(struct bastion_ctx *c) { return c ? ctx_pressure_full_cycle(c) : -1; }