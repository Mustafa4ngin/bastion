#include <stdio.h>
#include <stdint.h>
#include "bastion/bastion.h"

int main(int argc, char **argv) {
  bastion_ctx *c = bastion_ctx_create();
  if (!c) return 1;
  bastion_cap_t caps[16];
  for (int i=0; i<16; i++) bastion_create_memory(c, NULL, 8+i, &caps[i]);
  for (int i=0; i<5; i++) bastion_derive(c, caps[0], BASTION_RIGHT_ALL, &caps[i+8]);
  bastion_cap_t p; bastion_create_port(c, 32, &p);
  uint8_t d[8] = {0};
  bastion_send(c, 0, p, d, sizeof(d), caps, 2, NULL);
  bastion_ctx_force_growth(c, 2);
  bastion_ctx_compact(c);
  bastion_audit(c);
  bastion_stats_t st;
  bastion_ctx_get_stats(c, &st);
  printf("slots=%u used=%u\n", st.nslots, st.used);
  bastion_ctx_destroy(c);
  return 0;
}
