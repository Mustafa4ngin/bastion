#include <assert.h>
#include "bastion/bastion.h"

int main(void) {
  bastion_ctx *c = bastion_ctx_create();
  bastion_cap_t caps[24];
  for (int i=0; i<24; i++) {
    bastion_create_memory(c, NULL, 16 + (i%5), &caps[i]);
    if (i % 3 == 0) bastion_derive(c, caps[0], 0xf, &caps[i]);
  }
  for (int i=0; i<7; i++) {
    bastion_ctx_force_growth(c, 3);
    bastion_ctx_compact(c);
    bastion_audit(c);
  }
  bastion_cap_t p; bastion_create_port(c, 64, &p);
  uint8_t d[48]; bastion_cap_t sc[2] = {caps[0], caps[5]};
  for (int s=0; s<6; s++) bastion_send(c, 0, p, d, 24, sc, 2, NULL);
  for (int i=0; i<3; i++) {
    bastion_ctx_force_growth(c, 1);
    bastion_ctx_compact(c);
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
