#include <assert.h>
#include <string.h>
#include "bastion/bastion.h"

int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t mems[6];
  for (int i=0; i<6; i++) bastion_create_memory(c, NULL, 32, &mems[i]);
  bastion_cap_t p;
  bastion_create_port(c, 8, &p);
  uint8_t data[64]; memset(data, 0x55, sizeof(data));
  for (int s=0; s<5; s++) {
    bastion_send(c, 0, p, data, 16, mems, 2, NULL);
    bastion_ctx_force_growth(c, 1);
    bastion_ctx_compact(c);
    bastion_audit(c);
  }
  uint8_t r[64]; size_t dl; bastion_cap_t rc[4]; int n;
  bastion_recv(c, p, r, sizeof(r), &dl, rc, 4, &n);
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
 {bastion_cap_t y; bastion_create_memory(c,NULL,0+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,0%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,1+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,1%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,2+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,2%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,3+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,3%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,4+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,4%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,5+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,5%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,6+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,6%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,7+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,7%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,8+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,8%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,9+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,9%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,10+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,10%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,11+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,11%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,12+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,12%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,13+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,13%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,14+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,14%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,15+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,15%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,16+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,16%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,17+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,17%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,18+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,18%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,19+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,19%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,20+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,20%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,21+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,21%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,22+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,22%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,23+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,23%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,24+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,24%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,25+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,25%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,26+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,26%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,27+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,27%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,28+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,28%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,29+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,29%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,30+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,30%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,0+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,31%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,1+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,32%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,2+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,33%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,3+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,34%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,4+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,35%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,5+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,36%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,6+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,37%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,7+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,38%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,8+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,39%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,9+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,40%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,10+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,41%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,11+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,42%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,12+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,43%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,13+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,44%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,14+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,45%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,15+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,46%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,16+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,47%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,17+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,48%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,18+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,49%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,19+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,50%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,20+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,51%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,21+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,52%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,22+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,53%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,23+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,54%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,24+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,55%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,25+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,56%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,26+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,57%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,27+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,58%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,28+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,59%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,29+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,60%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,30+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,61%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,0+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,62%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,1+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,63%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,2+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,64%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,3+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,65%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,4+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,66%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,5+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,67%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,6+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,68%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,7+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,69%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,8+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,70%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,9+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,71%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,10+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,72%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,11+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,73%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,12+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,74%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,13+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,75%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,14+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,76%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,15+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,77%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,16+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,78%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,17+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,79%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,18+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,80%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,19+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,81%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,20+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,82%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,21+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,83%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,22+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,84%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,23+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,85%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,24+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,86%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,25+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,87%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,26+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,88%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,27+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,89%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,28+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,90%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,29+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,91%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,30+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,92%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,0+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,93%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,1+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,94%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,2+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,95%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,3+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,96%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,4+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,97%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,5+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,98%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,6+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,99%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,7+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,100%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,8+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,101%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,9+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,102%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,10+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,103%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,11+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,104%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,12+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,105%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,13+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,106%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,14+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,107%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,15+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,108%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,16+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,109%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,17+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,110%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,18+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,111%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,19+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,112%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,20+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,113%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,21+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,114%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,22+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,115%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,23+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,116%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,24+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,117%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,25+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,118%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,26+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,119%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,27+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,120%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,28+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,121%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,29+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,122%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,30+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,123%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,0+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,124%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,1+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,125%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,2+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,126%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,3+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,127%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,4+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,128%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,5+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,129%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,6+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,130%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,7+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,131%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,8+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,132%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,9+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,133%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,10+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,134%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,11+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,135%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,12+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,136%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,13+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,137%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,14+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,138%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,15+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,139%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,16+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,140%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,17+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,141%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,18+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,142%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,19+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,143%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,20+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,144%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,21+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,145%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,22+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,146%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,23+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,147%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,24+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,148%2+1); bastion_ctx_compact(c); bastion_audit(c);}
 {bastion_cap_t y; bastion_create_memory(c,NULL,25+1,&y); bastion_derive(c,y,0x7,&y); bastion_ctx_force_growth(c,149%2+1); bastion_ctx_compact(c); bastion_audit(c);}
