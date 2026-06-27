#include "internal.h"
#include <string.h>

int bastion_trace_run(const uint8_t *data, size_t size) {
  if (!data || size == 0) return 0;
  // simple trace: just count for demo
  return (int)(size % 32);
}
