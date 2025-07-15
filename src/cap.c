#include "internal.h"
#include <string.h>

uint64_t cap_pack(uint32_t g, uint32_t s, uint32_t r) { 
  return ((uint64_t)g << 32) | ((uint64_t)s << 16) | r; 
}

void cap_unpack(bastion_cap_t cap, uint32_t *g, uint32_t *s, uint32_t *r) { 
  *g = (cap >> 32) & 0xffffffffu; *s = (cap >> 16) & 0xffff; *r = cap & 0xffff; 
}

