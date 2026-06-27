#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t c1; bastion_create_memory(c, NULL, 8, &c1);
  bastion_stats_t st; bastion_ctx_get_stats(c, &st);
  bastion_ctx_destroy(c);
  return 0;
}
