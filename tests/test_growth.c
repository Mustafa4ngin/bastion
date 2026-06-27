#include <assert.h>
#include "bastion/bastion.h"
int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  for(int i=0;i<3;i++) bastion_ctx_force_growth(c, 2);
  bastion_ctx_compact(c);
  bastion_ctx_destroy(c);
  return 0;
}
