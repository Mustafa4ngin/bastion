#include "internal.h"
#include <stdint.h>

uint64_t cap_pack(uint32_t gen, uint32_t slot, uint32_t rights) {
    return ((uint64_t)gen << 32) | ((uint64_t)(slot & 0xffff) << 16) | (rights & 0xfff);
}

void cap_unpack(bastion_cap_t cap, uint32_t *gen, uint32_t *slot, uint32_t *rights) {
    *gen = (uint32_t)(cap >> 32);
    *slot = (uint32_t)((cap >> 16) & 0xffff);
    *rights = (uint32_t)(cap & 0xfff);
}

int cap_is_valid(bastion_cap_t cap) {
    uint32_t g, s, r;
    cap_unpack(cap, &g, &s, &r);
    return r != 0 && g != 0;
}