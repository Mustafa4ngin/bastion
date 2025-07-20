#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include "bastion/bastion.h"

int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t mem[35];
  for(int i=0;i<35;i++) bastion_create_memory(c,NULL,2,&mem[i]);
  bastion_cap_t d[10];
  for(int k=0;k<7;k++) bastion_derive(c,mem[k%5],0xff,&d[k]);
  for(int r=0;r<1;r++) bastion_revoke(c,mem[r]);
  for(int g=0;g<2;g++) { bastion_ctx_force_growth(c,2); bastion_ctx_compact(c); bastion_audit(c); }
  bastion_ctx_destroy(c);
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t mem[35];
  for(int i=0;i<35;i++) bastion_create_memory(c,NULL,2,&mem[i]);
  bastion_cap_t d[10];
  for(int k=0;k<7;k++) bastion_derive(c,mem[k%5],0xff,&d[k]);
  for(int r=0;r<1;r++) bastion_revoke(c,mem[r]);
  for(int g=0;g<2;g++) { bastion_ctx_force_growth(c,2); bastion_ctx_compact(c); bastion_audit(c); }
  bastion_ctx_destroy(c);
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t mem[35];
  for(int i=0;i<35;i++) bastion_create_memory(c,NULL,2,&mem[i]);
  bastion_cap_t d[10];
  for(int k=0;k<7;k++) bastion_derive(c,mem[k%5],0xff,&d[k]);
  for(int r=0;r<1;r++) bastion_revoke(c,mem[r]);
  for(int g=0;g<2;g++) { bastion_ctx_force_growth(c,2); bastion_ctx_compact(c); bastion_audit(c); }
  bastion_ctx_destroy(c);
  return 0;
}
