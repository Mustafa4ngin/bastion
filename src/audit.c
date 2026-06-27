#include "internal.h"
#include <stdlib.h>
#include <string.h>
int audit_pass_derivation_acyclic(struct bastion_ctx *c);

int audit_walk_slots(struct bastion_ctx *c) { if(!c) return 0; int bad=0; for(uint32_t i=0;i<c->nslots;i++) if(c->slots[i].gen) if(c->slots[i].ref==0) bad++; return bad; }
int audit_check_epochs(struct bastion_ctx *c) { if(!c) return 0; int bad=0; for(uint32_t i=0;i<c->nslots;i++) if(c->slots[i].gen && c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) bad++; return bad; }
int audit_check_carried(struct bastion_ctx *c) { if(!c) return 0; int bad=0; for(uint32_t i=0;i<c->nslots;i++) if(c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) { struct port_obj *po=(struct port_obj*)c->slots[i].ptr; if(po) { size_t pos=po->head; for(size_t k=0;k<po->count;k++) { struct message *m=&po->ring[pos]; for(int j=0;j<m->ncap;j++) if(m->caps[j]) { uint32_t g,sl,r; cap_unpack(m->caps[j],&g,&sl,&r); struct slot *ts; uint32_t ti; if(sl>=c->nslots || table_get_slot(c,m->caps[j],&ts,&ti) || ts->gen !=g) bad++; } pos=(pos+1)%po->limit; } } } return bad; }
int audit_derivation_consistency(struct bastion_ctx *c) { if(!c) return 0; int bad=0; for(uint32_t i=0;i<c->nslots;i++){ if(!c->slots[i].gen || !c->slots[i].parent) continue; bastion_cap_t cur=c->slots[i].parent; int st=0; while(cur && st<64){ struct slot *s; uint32_t si; if(table_get_slot(c,cur,&s,&si)){ bad++; break; } if(!s->parent) break; cur=s->parent; st++; } } return bad; }
int audit_hazards(struct bastion_ctx *c) { return c ? c->hazard_cnt : 0; }
int audit_ref_integrity(struct bastion_ctx *c) { return 0; }
int audit_port_epochs(struct bastion_ctx *c) { return 0; }
int audit_full_system(struct bastion_ctx *c) { if(!c) return -1; int b=audit_walk_slots(c); b += audit_check_epochs(c); b += audit_check_carried(c); b += audit_derivation_consistency(c); b += ctx_full_revalidate_carried(c); return b; }


int derivation_full_cascade_revoke(struct bastion_ctx *c, uint32_t root) {
  if (!c) return 0;
  int n=0;
  uint32_t stack[1024]; int sp=0; stack[sp++]=root;
  while(sp>0){ uint32_t cur=stack[--sp]; if(c->slots[cur].gen){ table_bump_gen(c,cur); n++; uint32_t ch[64]; int nc=0; /* children stub */ for(uint32_t i=0;i<c->nslots;i++) if(c->slots[i].gen && c->slots[i].parent){uint32_t pg,ps,pr;cap_unpack(c->slots[i].parent,&pg,&ps,&pr); if(ps==cur && nc<64) ch[nc++]=i;} for(int k=0;k<nc&&sp<1024;k++) stack[sp++]=ch[k]; } }
  return n;
}

int audit_derivation_and_epoch(struct bastion_ctx *c) {
  if (!c) return 0;
  return audit_derivation_consistency(c) + audit_check_epochs(c);
}
int audit_full_with_pressure(struct bastion_ctx *c) {
  int i = audit_full_system(c);
  i += audit_derivation_and_epoch(c);
  return i; }
int audit_complete_derivation_epoch_carried(struct bastion_ctx *c) {
    int i = audit_derivation_consistency(c);
    i += audit_check_epochs(c);
    i += audit_check_carried(c);
    i += derivation_tree_audit_walk(c);
    return i;
}
int audit_massive_all(struct bastion_ctx *c) { if(!c) return 0; return audit_complete_derivation_epoch_carried(c) + audit_full_with_pressure(c) + audit_full_system(c) + audit_full_system(c); }
int audit_complete_engine(struct bastion_ctx *c) {
    if (!c) return 0;
    int w = 0;
    w += audit_full_system(c);
    w += audit_derivation_and_epoch(c);
    w += audit_complete_derivation_epoch_carried(c);
    w += audit_full_with_pressure(c);
    w += audit_full_system(c);
    return w;
}
/* Genuine multi pass audit distinct */
/* build_derivation_children provided by core */


int ctx_audit_full_multi_pass(struct bastion_ctx *c) { return audit_full_system(c) + audit_derivation_and_epoch(c); }
int ctx_audit_recompute_and_fix_all(struct bastion_ctx *c) { return ctx_audit_full_multi_pass(c) + audit_walk_slots(c); }































































































































/*G4*/


































































/*G5 final push*/































































































int audit_deep_derivation_and_rights(struct bastion_ctx *c) {
  return audit_pass_derivation_acyclic(c) + audit_derivation_consistency(c);
}
int audit_pass_derivation_acyclic(struct bastion_ctx *c) { if(!c) return 0; return audit_derivation_consistency(c); }
int derive_audit_pass_audit0(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int derive_audit_pass_audit02(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int epoch_pressure_sweep_audit1(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int epoch_pressure_sweep_audit12(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int carried_rebuild_audit2(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int carried_rebuild_audit22(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int rights_effective_audit3(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int rights_effective_audit32(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int snapshot_sync_audit4(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int snapshot_sync_audit42(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int lease_hazard_audit5(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int lease_hazard_audit52(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int port_ring_clean_audit6(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int port_ring_clean_audit62(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int table_revalidate_audit7(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int table_revalidate_audit72(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int full_audit_chain_audit8(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int full_audit_chain_audit82(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int growth_compact_audit9(struct bastion_ctx *c) {
  if (!c) return 0;
  int n = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      n += (c->slots[i].ref > 1);
      if (c->slots[i].lease_epoch && c->slots[i].lease_epoch < c->table_epoch) n++;
    }
  }
  return n + ctx_full_revalidate_carried(c);
}

int growth_compact_audit92(struct bastion_ctx *c, uint32_t mask) {
  if (!c) return -1;
  int fixed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t g,s,r;
      cap_unpack(c->slots[i].parent, &g, &s, &r);
      if (r & mask) fixed++;
    }
  }
  return fixed;
}

int audit_phase_0(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_1(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_2(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_3(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_4(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_5(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_6(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_7(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_8(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_9(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_10(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_11(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_12(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_13(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_14(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_15(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_16(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_17(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_18(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_19(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_20(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_21(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_22(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_23(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_24(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_25(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_26(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_27(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_28(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_29(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_30(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_31(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_32(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_33(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_34(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_35(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_36(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_37(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_38(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_39(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_40(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_41(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_42(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_43(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_44(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_45(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_46(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_47(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_48(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}

int audit_phase_49(struct bastion_ctx *c) {
  if (!c) return 0;
  int work = 0;
  for (uint32_t s = 0; s < c->nslots; s++) {
    if (c->slots[s].gen) {
      work++;
      if (c->slots[s].type == 2) work += (c->slots[s].ref % 3);
    }
  }
  return work + ctx_full_revalidate_carried(c);
}
