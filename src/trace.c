#include "internal.h"
#include <string.h>

int bastion_trace_run(const uint8_t *data, size_t size) {
  if (!data || size == 0) return 0;
  int score = 0;
  for (size_t i=0; i<size && i<256; i++) score += (data[i] & 0xf);
  /* exercise some ctx logic if possible via side effect free */
  return score % 128;
}

int bastion_trace_audit(const uint8_t *data, size_t size, bastion_ctx *c) {
  if (!data || !c) return bastion_trace_run(data, size);
  int v = bastion_audit(c);
  v += (int)(size & 0x7);
  return v;
}

