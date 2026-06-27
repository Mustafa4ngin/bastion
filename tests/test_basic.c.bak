#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "bastion/bastion.h"

static void fill_pattern(uint8_t *p, size_t n, uint32_t seed) {
  for (size_t i = 0; i < n; i++) p[i] = (uint8_t)((seed + i * 31) & 0xff);
}

int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  assert(c != NULL);

  bastion_cap_t caps[32];
  for (int i = 0; i < 32; i++) {
    size_t sz = 16 + (i % 7) * 8;
    assert(bastion_create_memory(c, NULL, sz, &caps[i]) == 0);
    assert(bastion_check(c, caps[i], BASTION_RIGHT_READ) == 0);
  }

  bastion_cap_t derived[16];
  for (int i = 0; i < 16; i++) {
    uint32_t r = (i % 3 == 0) ? BASTION_RIGHT_ALL : (BASTION_RIGHT_READ | BASTION_RIGHT_WRITE);
    assert(bastion_derive(c, caps[i % 32], r, &derived[i]) == 0);
    assert(bastion_check(c, derived[i], r) == 0);
  }

  for (int i = 0; i < 8; i++) {
    assert(bastion_revoke(c, caps[i]) == 0);
  }

  for (int i = 0; i < 5; i++) {
    assert(bastion_ctx_force_growth(c, 2) == 0);
    assert(bastion_ctx_compact(c) == 0);
    bastion_audit(c);
  }

  bastion_cap_t p;
  assert(bastion_create_port(c, 8, &p) == 0);

  uint8_t buf[128];
  fill_pattern(buf, sizeof(buf), 0xAB);
  bastion_cap_t sc[2] = {derived[0], derived[1]};
  for (int k = 0; k < 4; k++) {
    assert(bastion_send(c, 0, p, buf, 32 + k*4, sc, 2, NULL) == 0);
  }

  uint8_t rbuf[256]; size_t dlen = 0; bastion_cap_t rcaps[4]; int nout = 0;
  for (int k = 0; k < 4; k++) {
    assert(bastion_recv(c, p, rbuf, sizeof(rbuf), &dlen, rcaps, 4, &nout) == 0);
    assert(dlen > 0);
  }

  bastion_ctx_destroy(c);
  return 0;
}

  { bastion_cap_t t0; if(bastion_create_memory(c,NULL,5,&t0)==0){ bastion_derive(c,t0,0xf,&t0); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t1; if(bastion_create_memory(c,NULL,6,&t1)==0){ bastion_derive(c,t1,0xf,&t1); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t2; if(bastion_create_memory(c,NULL,7,&t2)==0){ bastion_derive(c,t2,0xf,&t2); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t3; if(bastion_create_memory(c,NULL,8,&t3)==0){ bastion_derive(c,t3,0xf,&t3); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t4; if(bastion_create_memory(c,NULL,9,&t4)==0){ bastion_derive(c,t4,0xf,&t4); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t5; if(bastion_create_memory(c,NULL,10,&t5)==0){ bastion_derive(c,t5,0xf,&t5); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t6; if(bastion_create_memory(c,NULL,11,&t6)==0){ bastion_derive(c,t6,0xf,&t6); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t7; if(bastion_create_memory(c,NULL,12,&t7)==0){ bastion_derive(c,t7,0xf,&t7); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t8; if(bastion_create_memory(c,NULL,13,&t8)==0){ bastion_derive(c,t8,0xf,&t8); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t9; if(bastion_create_memory(c,NULL,14,&t9)==0){ bastion_derive(c,t9,0xf,&t9); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t10; if(bastion_create_memory(c,NULL,15,&t10)==0){ bastion_derive(c,t10,0xf,&t10); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t11; if(bastion_create_memory(c,NULL,16,&t11)==0){ bastion_derive(c,t11,0xf,&t11); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t12; if(bastion_create_memory(c,NULL,17,&t12)==0){ bastion_derive(c,t12,0xf,&t12); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t13; if(bastion_create_memory(c,NULL,18,&t13)==0){ bastion_derive(c,t13,0xf,&t13); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t14; if(bastion_create_memory(c,NULL,19,&t14)==0){ bastion_derive(c,t14,0xf,&t14); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t15; if(bastion_create_memory(c,NULL,20,&t15)==0){ bastion_derive(c,t15,0xf,&t15); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t16; if(bastion_create_memory(c,NULL,21,&t16)==0){ bastion_derive(c,t16,0xf,&t16); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t17; if(bastion_create_memory(c,NULL,22,&t17)==0){ bastion_derive(c,t17,0xf,&t17); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t18; if(bastion_create_memory(c,NULL,23,&t18)==0){ bastion_derive(c,t18,0xf,&t18); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t19; if(bastion_create_memory(c,NULL,24,&t19)==0){ bastion_derive(c,t19,0xf,&t19); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t20; if(bastion_create_memory(c,NULL,25,&t20)==0){ bastion_derive(c,t20,0xf,&t20); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t21; if(bastion_create_memory(c,NULL,26,&t21)==0){ bastion_derive(c,t21,0xf,&t21); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t22; if(bastion_create_memory(c,NULL,27,&t22)==0){ bastion_derive(c,t22,0xf,&t22); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t23; if(bastion_create_memory(c,NULL,5,&t23)==0){ bastion_derive(c,t23,0xf,&t23); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t24; if(bastion_create_memory(c,NULL,6,&t24)==0){ bastion_derive(c,t24,0xf,&t24); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t25; if(bastion_create_memory(c,NULL,7,&t25)==0){ bastion_derive(c,t25,0xf,&t25); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t26; if(bastion_create_memory(c,NULL,8,&t26)==0){ bastion_derive(c,t26,0xf,&t26); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t27; if(bastion_create_memory(c,NULL,9,&t27)==0){ bastion_derive(c,t27,0xf,&t27); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t28; if(bastion_create_memory(c,NULL,10,&t28)==0){ bastion_derive(c,t28,0xf,&t28); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t29; if(bastion_create_memory(c,NULL,11,&t29)==0){ bastion_derive(c,t29,0xf,&t29); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t30; if(bastion_create_memory(c,NULL,12,&t30)==0){ bastion_derive(c,t30,0xf,&t30); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t31; if(bastion_create_memory(c,NULL,13,&t31)==0){ bastion_derive(c,t31,0xf,&t31); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t32; if(bastion_create_memory(c,NULL,14,&t32)==0){ bastion_derive(c,t32,0xf,&t32); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t33; if(bastion_create_memory(c,NULL,15,&t33)==0){ bastion_derive(c,t33,0xf,&t33); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t34; if(bastion_create_memory(c,NULL,16,&t34)==0){ bastion_derive(c,t34,0xf,&t34); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t35; if(bastion_create_memory(c,NULL,17,&t35)==0){ bastion_derive(c,t35,0xf,&t35); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t36; if(bastion_create_memory(c,NULL,18,&t36)==0){ bastion_derive(c,t36,0xf,&t36); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t37; if(bastion_create_memory(c,NULL,19,&t37)==0){ bastion_derive(c,t37,0xf,&t37); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t38; if(bastion_create_memory(c,NULL,20,&t38)==0){ bastion_derive(c,t38,0xf,&t38); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t39; if(bastion_create_memory(c,NULL,21,&t39)==0){ bastion_derive(c,t39,0xf,&t39); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t40; if(bastion_create_memory(c,NULL,22,&t40)==0){ bastion_derive(c,t40,0xf,&t40); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t41; if(bastion_create_memory(c,NULL,23,&t41)==0){ bastion_derive(c,t41,0xf,&t41); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t42; if(bastion_create_memory(c,NULL,24,&t42)==0){ bastion_derive(c,t42,0xf,&t42); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t43; if(bastion_create_memory(c,NULL,25,&t43)==0){ bastion_derive(c,t43,0xf,&t43); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t44; if(bastion_create_memory(c,NULL,26,&t44)==0){ bastion_derive(c,t44,0xf,&t44); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t45; if(bastion_create_memory(c,NULL,27,&t45)==0){ bastion_derive(c,t45,0xf,&t45); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t46; if(bastion_create_memory(c,NULL,5,&t46)==0){ bastion_derive(c,t46,0xf,&t46); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t47; if(bastion_create_memory(c,NULL,6,&t47)==0){ bastion_derive(c,t47,0xf,&t47); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t48; if(bastion_create_memory(c,NULL,7,&t48)==0){ bastion_derive(c,t48,0xf,&t48); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t49; if(bastion_create_memory(c,NULL,8,&t49)==0){ bastion_derive(c,t49,0xf,&t49); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t50; if(bastion_create_memory(c,NULL,9,&t50)==0){ bastion_derive(c,t50,0xf,&t50); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t51; if(bastion_create_memory(c,NULL,10,&t51)==0){ bastion_derive(c,t51,0xf,&t51); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t52; if(bastion_create_memory(c,NULL,11,&t52)==0){ bastion_derive(c,t52,0xf,&t52); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t53; if(bastion_create_memory(c,NULL,12,&t53)==0){ bastion_derive(c,t53,0xf,&t53); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t54; if(bastion_create_memory(c,NULL,13,&t54)==0){ bastion_derive(c,t54,0xf,&t54); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t55; if(bastion_create_memory(c,NULL,14,&t55)==0){ bastion_derive(c,t55,0xf,&t55); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t56; if(bastion_create_memory(c,NULL,15,&t56)==0){ bastion_derive(c,t56,0xf,&t56); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t57; if(bastion_create_memory(c,NULL,16,&t57)==0){ bastion_derive(c,t57,0xf,&t57); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t58; if(bastion_create_memory(c,NULL,17,&t58)==0){ bastion_derive(c,t58,0xf,&t58); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t59; if(bastion_create_memory(c,NULL,18,&t59)==0){ bastion_derive(c,t59,0xf,&t59); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t60; if(bastion_create_memory(c,NULL,19,&t60)==0){ bastion_derive(c,t60,0xf,&t60); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t61; if(bastion_create_memory(c,NULL,20,&t61)==0){ bastion_derive(c,t61,0xf,&t61); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t62; if(bastion_create_memory(c,NULL,21,&t62)==0){ bastion_derive(c,t62,0xf,&t62); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t63; if(bastion_create_memory(c,NULL,22,&t63)==0){ bastion_derive(c,t63,0xf,&t63); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t64; if(bastion_create_memory(c,NULL,23,&t64)==0){ bastion_derive(c,t64,0xf,&t64); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t65; if(bastion_create_memory(c,NULL,24,&t65)==0){ bastion_derive(c,t65,0xf,&t65); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t66; if(bastion_create_memory(c,NULL,25,&t66)==0){ bastion_derive(c,t66,0xf,&t66); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t67; if(bastion_create_memory(c,NULL,26,&t67)==0){ bastion_derive(c,t67,0xf,&t67); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t68; if(bastion_create_memory(c,NULL,27,&t68)==0){ bastion_derive(c,t68,0xf,&t68); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t69; if(bastion_create_memory(c,NULL,5,&t69)==0){ bastion_derive(c,t69,0xf,&t69); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t70; if(bastion_create_memory(c,NULL,6,&t70)==0){ bastion_derive(c,t70,0xf,&t70); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t71; if(bastion_create_memory(c,NULL,7,&t71)==0){ bastion_derive(c,t71,0xf,&t71); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t72; if(bastion_create_memory(c,NULL,8,&t72)==0){ bastion_derive(c,t72,0xf,&t72); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t73; if(bastion_create_memory(c,NULL,9,&t73)==0){ bastion_derive(c,t73,0xf,&t73); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t74; if(bastion_create_memory(c,NULL,10,&t74)==0){ bastion_derive(c,t74,0xf,&t74); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t75; if(bastion_create_memory(c,NULL,11,&t75)==0){ bastion_derive(c,t75,0xf,&t75); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t76; if(bastion_create_memory(c,NULL,12,&t76)==0){ bastion_derive(c,t76,0xf,&t76); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t77; if(bastion_create_memory(c,NULL,13,&t77)==0){ bastion_derive(c,t77,0xf,&t77); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t78; if(bastion_create_memory(c,NULL,14,&t78)==0){ bastion_derive(c,t78,0xf,&t78); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }
  { bastion_cap_t t79; if(bastion_create_memory(c,NULL,15,&t79)==0){ bastion_derive(c,t79,0xf,&t79); bastion_ctx_force_growth(c,1); bastion_ctx_compact(c); bastion_audit(c); } }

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
