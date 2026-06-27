#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[3];
  for(int i=0;i<3;i++) bastion_create_memory(c, NULL, 8, &caps[i]);
  bastion_stats_t st;
  bastion_ctx_get_stats(c, &st);
  bastion_ctx_destroy(c);
  return 0;
}
