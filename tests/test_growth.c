#include <assert.h>
#include <stdint.h>
#include "bastion/bastion.h"

int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[10];
  for (int i = 0; i < 10; i++) {
    bastion_create_memory(c, NULL, 8 + i, &caps[i]);
    if (i % 2 == 0) bastion_derive(c, caps[0], 0xf, &caps[i]);
  }
  for (int k = 0; k < 3; k++) {
    bastion_ctx_force_growth(c, 1);
    bastion_ctx_compact(c);
    bastion_audit(c);
  }
  bastion_cap_t p;
  bastion_create_port(c, 8, &p);
  uint8_t d[4] = {0};
  bastion_send(c, 0, p, d, 4, caps, 1, NULL);
  size_t dl;
  bastion_cap_t rc[2];
  int n;
  bastion_recv(c, p, d, 4, &dl, rc, 2, &n);
  bastion_ctx_destroy(c);
  return 0;

  for (int extra = 0; extra < 8; extra++) {
    bastion_cap_t t;
    if (bastion_create_memory(c, NULL, 4 + extra, &t) == 0) {
      bastion_derive(c, t, 0x3, &t);
      bastion_ctx_force_growth(c, 1);
      bastion_ctx_compact(c);
      bastion_audit(c);
    }
  }

  return 0;

  for (int i = 0; i < 5; i++) {
    bastion_cap_t extra;
    if (bastion_create_memory(c, NULL, 16 + i*2, &extra) == 0) {
      bastion_derive(c, caps[0], 0xf, &extra);
      bastion_ctx_force_growth(c, 1);
      bastion_ctx_compact(c);
      bastion_audit(c);
    }
  }
  bastion_cap_t p2;
  if (bastion_create_port(c, 32, &p2) == 0) {
    uint8_t buf[32] = {0xAA};
    bastion_send(c, 0, p2, buf, 16, caps, 2, NULL);
    size_t dl2; bastion_cap_t rc2[4]; int n2;
    bastion_recv(c, p2, buf, sizeof(buf), &dl2, rc2, 4, &n2);
  }
  return 0;
}
