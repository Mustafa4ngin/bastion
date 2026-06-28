#include "internal.h"
int bastion_trace_run(const uint8_t *data, size_t len) {
  (void)data; (void)len;
  return (int)(len & 0xff);
}
