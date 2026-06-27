#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[5];
  for (int i = 0; i < 5; i++) bastion_create_memory(c, NULL, 8, &caps[i]);
  bastion_stats_t st;
  assert(bastion_ctx_get_stats(c, &st) == 0);
  bastion_ctx_force_growth(c, 2);
  bastion_ctx_compact(c);
  bastion_ctx_get_stats(c, &st);
  bastion_ctx_destroy(c);
  return 0;
}
