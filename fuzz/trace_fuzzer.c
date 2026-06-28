#include <stdint.h>
#include <stddef.h>
#include "bastion/bastion.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  return bastion_trace_run(data, size);
}
