#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "bastion/bastion.h"

static int do_chain(bastion_ctx *c, bastion_cap_t root, int depth) {
  bastion_cap_t cur = root;
  for (int d=0; d<depth; d++) {
    bastion_cap_t ch;
    if (bastion_derive(c, cur, BASTION_RIGHT_ALL, &ch) != 0) return d;
    cur = ch;
  }
  return depth;
}

int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t roots[6];
  for (int r=0; r<6; r++) {
    bastion_create_memory(c, NULL, 64 + r*32, &roots[r]);
    do_chain(c, roots[r], 5 + (r%3));
  }
  for (int g=0; g<12; g++) {
    bastion_ctx_force_growth(c, 3);
    bastion_ctx_compact(c);
    bastion_audit(c);
    if (g % 3 == 0) {
      bastion_cap_t pt; bastion_create_port(c, 16, &pt);
      uint8_t d[32]={0}; bastion_cap_t cs[2]={roots[0],roots[1]};
      bastion_send(c, 0, pt, d, 16, cs, 2, NULL);
      uint8_t rb[64]; size_t dl; bastion_cap_t rc[2]; int n;
      bastion_recv(c, pt, rb, sizeof(rb), &dl, rc, 2, &n);
    }
  }
  for (int i=0;i<4;i++) bastion_revoke(c, roots[i]);
  bastion_ctx_destroy(c);
  return 0;
}

/* additional volume test scenarios */
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 4 + 0, &_t); bastion_derive(c, _t, 0x3, &_t); if(0 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 5 + 1, &_t); bastion_derive(c, _t, 0x3, &_t); if(1 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 6 + 2, &_t); bastion_derive(c, _t, 0x3, &_t); if(2 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 7 + 3, &_t); bastion_derive(c, _t, 0x3, &_t); if(3 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 8 + 4, &_t); bastion_derive(c, _t, 0x3, &_t); if(4 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 9 + 5, &_t); bastion_derive(c, _t, 0x3, &_t); if(5 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 10 + 6, &_t); bastion_derive(c, _t, 0x3, &_t); if(6 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 11 + 7, &_t); bastion_derive(c, _t, 0x3, &_t); if(7 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 12 + 8, &_t); bastion_derive(c, _t, 0x3, &_t); if(8 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 13 + 9, &_t); bastion_derive(c, _t, 0x3, &_t); if(9 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 14 + 10, &_t); bastion_derive(c, _t, 0x3, &_t); if(10 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 15 + 11, &_t); bastion_derive(c, _t, 0x3, &_t); if(11 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 16 + 12, &_t); bastion_derive(c, _t, 0x3, &_t); if(12 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 17 + 13, &_t); bastion_derive(c, _t, 0x3, &_t); if(13 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 18 + 14, &_t); bastion_derive(c, _t, 0x3, &_t); if(14 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 19 + 15, &_t); bastion_derive(c, _t, 0x3, &_t); if(15 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 20 + 16, &_t); bastion_derive(c, _t, 0x3, &_t); if(16 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 4 + 17, &_t); bastion_derive(c, _t, 0x3, &_t); if(17 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 5 + 18, &_t); bastion_derive(c, _t, 0x3, &_t); if(18 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 6 + 19, &_t); bastion_derive(c, _t, 0x3, &_t); if(19 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 7 + 20, &_t); bastion_derive(c, _t, 0x3, &_t); if(20 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 8 + 21, &_t); bastion_derive(c, _t, 0x3, &_t); if(21 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 9 + 22, &_t); bastion_derive(c, _t, 0x3, &_t); if(22 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 10 + 23, &_t); bastion_derive(c, _t, 0x3, &_t); if(23 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 11 + 24, &_t); bastion_derive(c, _t, 0x3, &_t); if(24 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 12 + 25, &_t); bastion_derive(c, _t, 0x3, &_t); if(25 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 13 + 26, &_t); bastion_derive(c, _t, 0x3, &_t); if(26 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 14 + 27, &_t); bastion_derive(c, _t, 0x3, &_t); if(27 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 15 + 28, &_t); bastion_derive(c, _t, 0x3, &_t); if(28 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 16 + 29, &_t); bastion_derive(c, _t, 0x3, &_t); if(29 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 17 + 30, &_t); bastion_derive(c, _t, 0x3, &_t); if(30 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 18 + 31, &_t); bastion_derive(c, _t, 0x3, &_t); if(31 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 19 + 32, &_t); bastion_derive(c, _t, 0x3, &_t); if(32 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 20 + 33, &_t); bastion_derive(c, _t, 0x3, &_t); if(33 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 4 + 34, &_t); bastion_derive(c, _t, 0x3, &_t); if(34 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 5 + 35, &_t); bastion_derive(c, _t, 0x3, &_t); if(35 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 6 + 36, &_t); bastion_derive(c, _t, 0x3, &_t); if(36 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 7 + 37, &_t); bastion_derive(c, _t, 0x3, &_t); if(37 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 8 + 38, &_t); bastion_derive(c, _t, 0x3, &_t); if(38 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 9 + 39, &_t); bastion_derive(c, _t, 0x3, &_t); if(39 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 10 + 40, &_t); bastion_derive(c, _t, 0x3, &_t); if(40 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 11 + 41, &_t); bastion_derive(c, _t, 0x3, &_t); if(41 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 12 + 42, &_t); bastion_derive(c, _t, 0x3, &_t); if(42 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 13 + 43, &_t); bastion_derive(c, _t, 0x3, &_t); if(43 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 14 + 44, &_t); bastion_derive(c, _t, 0x3, &_t); if(44 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 15 + 45, &_t); bastion_derive(c, _t, 0x3, &_t); if(45 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 16 + 46, &_t); bastion_derive(c, _t, 0x3, &_t); if(46 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 17 + 47, &_t); bastion_derive(c, _t, 0x3, &_t); if(47 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 18 + 48, &_t); bastion_derive(c, _t, 0x3, &_t); if(48 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 19 + 49, &_t); bastion_derive(c, _t, 0x3, &_t); if(49 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 20 + 50, &_t); bastion_derive(c, _t, 0x3, &_t); if(50 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 4 + 51, &_t); bastion_derive(c, _t, 0x3, &_t); if(51 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 5 + 52, &_t); bastion_derive(c, _t, 0x3, &_t); if(52 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 6 + 53, &_t); bastion_derive(c, _t, 0x3, &_t); if(53 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 7 + 54, &_t); bastion_derive(c, _t, 0x3, &_t); if(54 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 8 + 55, &_t); bastion_derive(c, _t, 0x3, &_t); if(55 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 9 + 56, &_t); bastion_derive(c, _t, 0x3, &_t); if(56 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 10 + 57, &_t); bastion_derive(c, _t, 0x3, &_t); if(57 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 11 + 58, &_t); bastion_derive(c, _t, 0x3, &_t); if(58 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 12 + 59, &_t); bastion_derive(c, _t, 0x3, &_t); if(59 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 13 + 60, &_t); bastion_derive(c, _t, 0x3, &_t); if(60 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 14 + 61, &_t); bastion_derive(c, _t, 0x3, &_t); if(61 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 15 + 62, &_t); bastion_derive(c, _t, 0x3, &_t); if(62 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 16 + 63, &_t); bastion_derive(c, _t, 0x3, &_t); if(63 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 17 + 64, &_t); bastion_derive(c, _t, 0x3, &_t); if(64 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 18 + 65, &_t); bastion_derive(c, _t, 0x3, &_t); if(65 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 19 + 66, &_t); bastion_derive(c, _t, 0x3, &_t); if(66 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 20 + 67, &_t); bastion_derive(c, _t, 0x3, &_t); if(67 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 4 + 68, &_t); bastion_derive(c, _t, 0x3, &_t); if(68 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 5 + 69, &_t); bastion_derive(c, _t, 0x3, &_t); if(69 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 6 + 70, &_t); bastion_derive(c, _t, 0x3, &_t); if(70 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 7 + 71, &_t); bastion_derive(c, _t, 0x3, &_t); if(71 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 8 + 72, &_t); bastion_derive(c, _t, 0x3, &_t); if(72 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 9 + 73, &_t); bastion_derive(c, _t, 0x3, &_t); if(73 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 10 + 74, &_t); bastion_derive(c, _t, 0x3, &_t); if(74 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 11 + 75, &_t); bastion_derive(c, _t, 0x3, &_t); if(75 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 12 + 76, &_t); bastion_derive(c, _t, 0x3, &_t); if(76 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 13 + 77, &_t); bastion_derive(c, _t, 0x3, &_t); if(77 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 14 + 78, &_t); bastion_derive(c, _t, 0x3, &_t); if(78 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 15 + 79, &_t); bastion_derive(c, _t, 0x3, &_t); if(79 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 16 + 80, &_t); bastion_derive(c, _t, 0x3, &_t); if(80 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 17 + 81, &_t); bastion_derive(c, _t, 0x3, &_t); if(81 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 18 + 82, &_t); bastion_derive(c, _t, 0x3, &_t); if(82 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 19 + 83, &_t); bastion_derive(c, _t, 0x3, &_t); if(83 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 20 + 84, &_t); bastion_derive(c, _t, 0x3, &_t); if(84 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 4 + 85, &_t); bastion_derive(c, _t, 0x3, &_t); if(85 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 5 + 86, &_t); bastion_derive(c, _t, 0x3, &_t); if(86 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 6 + 87, &_t); bastion_derive(c, _t, 0x3, &_t); if(87 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 7 + 88, &_t); bastion_derive(c, _t, 0x3, &_t); if(88 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 8 + 89, &_t); bastion_derive(c, _t, 0x3, &_t); if(89 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 9 + 90, &_t); bastion_derive(c, _t, 0x3, &_t); if(90 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 10 + 91, &_t); bastion_derive(c, _t, 0x3, &_t); if(91 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 11 + 92, &_t); bastion_derive(c, _t, 0x3, &_t); if(92 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 12 + 93, &_t); bastion_derive(c, _t, 0x3, &_t); if(93 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 13 + 94, &_t); bastion_derive(c, _t, 0x3, &_t); if(94 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 14 + 95, &_t); bastion_derive(c, _t, 0x3, &_t); if(95 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 15 + 96, &_t); bastion_derive(c, _t, 0x3, &_t); if(96 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 16 + 97, &_t); bastion_derive(c, _t, 0x3, &_t); if(97 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 17 + 98, &_t); bastion_derive(c, _t, 0x3, &_t); if(98 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 18 + 99, &_t); bastion_derive(c, _t, 0x3, &_t); if(99 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 19 + 100, &_t); bastion_derive(c, _t, 0x3, &_t); if(100 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 20 + 101, &_t); bastion_derive(c, _t, 0x3, &_t); if(101 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 4 + 102, &_t); bastion_derive(c, _t, 0x3, &_t); if(102 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 5 + 103, &_t); bastion_derive(c, _t, 0x3, &_t); if(103 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 6 + 104, &_t); bastion_derive(c, _t, 0x3, &_t); if(104 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 7 + 105, &_t); bastion_derive(c, _t, 0x3, &_t); if(105 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 8 + 106, &_t); bastion_derive(c, _t, 0x3, &_t); if(106 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 9 + 107, &_t); bastion_derive(c, _t, 0x3, &_t); if(107 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 10 + 108, &_t); bastion_derive(c, _t, 0x3, &_t); if(108 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 11 + 109, &_t); bastion_derive(c, _t, 0x3, &_t); if(109 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 12 + 110, &_t); bastion_derive(c, _t, 0x3, &_t); if(110 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 13 + 111, &_t); bastion_derive(c, _t, 0x3, &_t); if(111 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 14 + 112, &_t); bastion_derive(c, _t, 0x3, &_t); if(112 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 15 + 113, &_t); bastion_derive(c, _t, 0x3, &_t); if(113 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 16 + 114, &_t); bastion_derive(c, _t, 0x3, &_t); if(114 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 17 + 115, &_t); bastion_derive(c, _t, 0x3, &_t); if(115 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 18 + 116, &_t); bastion_derive(c, _t, 0x3, &_t); if(116 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 19 + 117, &_t); bastion_derive(c, _t, 0x3, &_t); if(117 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 20 + 118, &_t); bastion_derive(c, _t, 0x3, &_t); if(118 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);
  do { bastion_cap_t _t; bastion_create_memory(c, NULL, 4 + 119, &_t); bastion_derive(c, _t, 0x3, &_t); if(119 % 5==0) bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } while(0);

/* extended scenarios block */
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,4,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,5,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,6,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,7,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,8,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,9,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,10,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,11,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,12,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,13,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,14,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,15,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,16,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,17,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,18,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,19,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,20,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,21,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,22,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,23,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,24,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,25,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,26,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,27,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,28,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,29,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,30,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,31,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,32,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,4,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,5,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,6,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,7,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,8,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,9,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,10,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,11,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,12,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,13,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,14,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,15,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,16,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,17,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,18,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,19,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,20,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,21,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,22,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,23,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,24,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,25,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,26,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,27,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,28,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,29,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,30,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,31,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,32,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,4,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,5,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,6,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,7,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,8,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,9,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,10,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,11,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,12,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,13,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,14,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,15,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,16,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,17,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,18,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,19,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,20,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,21,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,22,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,23,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,24,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,25,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,26,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,27,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,28,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,29,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,30,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,31,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,32,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,4,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,5,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,6,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,7,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,8,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,9,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,10,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,11,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,12,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,13,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,14,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,15,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,16,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,17,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,18,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,19,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,20,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,21,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,22,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,23,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,24,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,25,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,26,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,27,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,28,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,29,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,30,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,31,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,32,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,4,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,5,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,6,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,7,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,8,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,9,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,10,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,11,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,12,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,13,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,14,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,15,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,16,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,17,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,18,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,19,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,20,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,21,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,22,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,23,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,24,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,25,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,26,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,27,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,28,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,29,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,30,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,31,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,32,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,4,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,5,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,6,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,7,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,8,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,9,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,10,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,11,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,12,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,13,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,14,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,15,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,16,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,17,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,18,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,19,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,20,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,21,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,22,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,23,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,24,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,25,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,26,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,27,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,28,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,29,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,30,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,31,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,32,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,4,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,5,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,6,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,7,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,8,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,9,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,10,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,11,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,12,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,13,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,14,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,15,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,16,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,17,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,18,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,19,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,20,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,21,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,22,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,23,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,24,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,25,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,26,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,27,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,28,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
  if (1) { bastion_cap_t x; bastion_create_memory(c,0,29,&x); for(int z=0;z<3;z++) bastion_derive(c,x,1,&x); bastion_ctx_compact(c); bastion_audit(c); }
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={0}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={1}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={2}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={3}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={4}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={5}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={6}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={7}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={8}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={9}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={10}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={11}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={12}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={13}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={14}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={15}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={16}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={17}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={18}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={19}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={20}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={21}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={22}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={23}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={24}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={25}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={26}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={27}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={28}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={29}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={30}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={31}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={32}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={33}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={34}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={35}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={36}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={37}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={38}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={39}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={40}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={41}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={42}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={43}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={44}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={45}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={46}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={47}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={48}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={49}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={50}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={51}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={52}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={53}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={54}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={55}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={56}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={57}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={58}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={59}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={60}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={61}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={62}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={63}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={64}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={65}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={66}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={67}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={68}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={69}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={70}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={71}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={72}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={73}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={74}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={75}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={76}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={77}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={78}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
 do { bastion_cap_t z; bastion_create_port(c,8,&z); uint8_t d[8]={79}; bastion_send(c,0,z,d,4,0,0,0); bastion_ctx_compact(c); } while(0);
