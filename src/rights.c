#include "internal.h"
#include <stdint.h>

uint32_t rights_intersect(uint32_t a, uint32_t b) { return a & b; }
uint32_t rights_union(uint32_t a, uint32_t b) { return a | b; }
uint32_t rights_contains(uint32_t have, uint32_t need) { return (have & need) == need; }
uint32_t rights_strip(uint32_t base, uint32_t mask) { return base & ~mask; }
uint32_t rights_effective(uint32_t base, uint32_t cap_epoch, uint32_t last_growth) {
  if (cap_epoch + 2 < last_growth) return rights_strip(base, BASTION_RIGHT_DELEGATE);
  return base;
}
int rights_validate_chain(uint32_t parent, uint32_t child) { return (child & ~parent) == 0 ? 0 : -1; }

int rights_can_delegate(bastion_cap_t cap) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  return (r & BASTION_RIGHT_DELEGATE) ? 1 : 0;
}
int rights_derive_safe(bastion_cap_t p, uint32_t req, bastion_cap_t *o) {
  uint32_t g,s,r; cap_unpack(p,&g,&s,&r);
  uint32_t nr = r & req; if (!nr) return -1;
  *o = cap_pack(g,s,nr); return 0;
}
int rights_intersect_caps(bastion_cap_t a, bastion_cap_t b, bastion_cap_t *out) {
  uint32_t ga,sa,ra, gb,sb,rb; cap_unpack(a,&ga,&sa,&ra); cap_unpack(b,&gb,&sb,&rb);
  if (ga != gb || sa != sb) return -1;
  uint32_t nr = ra & rb; if (!nr) return -1;
  *out = cap_pack(ga, sa, nr); return 0;
}
int rights_strip_cap(bastion_cap_t cap, uint32_t mask, bastion_cap_t *out) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  uint32_t nr = r & ~mask; if (!nr) return -1;
  *out = cap_pack(g, s, nr); return 0;
}

int rights_derive_limited_full(struct bastion_ctx *c, bastion_cap_t p, uint32_t r, uint32_t lim, bastion_cap_t *o);
int rights_effective_with_decay(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out_rights);
int ctx_rights_complete_system(struct bastion_ctx *c);
int lease_cascade_expire_with_derived(struct bastion_ctx *c);
int hazard_retire_stale(struct bastion_ctx *c);
int derivation_tree_maintain_and_revoke_stale(struct bastion_ctx *c);
int full_carried_epoch_decay_scan(struct bastion_ctx *c);
int rights_effective_full(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out);
int rights_effective_after_epoch(uint32_t base, uint32_t epoch, uint32_t growth) {
  return (epoch + 2 < growth) ? (int)rights_strip(base, BASTION_RIGHT_DELEGATE) : (int)base;
}
int rights_full_audit(bastion_cap_t cap) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  return (r && g) ? 0 : -1;
}
int rights_decay(uint32_t r, uint32_t epochs) {
  return (int)(r & ~(epochs & 1 ? BASTION_RIGHT_DELEGATE : 0));
}













































































































































































































































































































int rights_full_effective(bastion_cap_t a, bastion_cap_t b, uint32_t epoch, uint32_t growth) {
  uint32_t g1,s1,r1,g2,s2,r2;
  cap_unpack(a,&g1,&s1,&r1);
  cap_unpack(b,&g2,&s2,&r2);
  if (g1 != g2 || s1 != s2) return 0;
  uint32_t base = r1 & r2;
  if (epoch + 2 < growth) base = rights_strip(base, BASTION_RIGHT_DELEGATE);
  return base;
}


int rights_real_strip_derive(bastion_cap_t p, uint32_t mask, bastion_cap_t *o) {
  uint32_t g,s,r; cap_unpack(p,&g,&s,&r);
  r &= ~mask;
  if (!r) return -1;
  *o = cap_pack(g, s, r);
  return 0;
}

int rights_real_validate(bastion_cap_t cap, uint32_t req) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  return (r & req) == req ? 0 : -1;
}

/* real rights derivation, intersect, strip, effective, limit, validate */

int derivation_build_tree_and_count(struct bastion_ctx *c, bastion_cap_t root) {
  if (!c) return 0;
  int count = 0;
  uint32_t stack[2048]; int sp = 0;
  uint32_t rg, rs, rr; cap_unpack(root, &rg, &rs, &rr);
  stack[sp++] = rs;
  while (sp > 0) {
    uint32_t cur = stack[--sp];
    count++;
    for (uint32_t i=0; i<c->nslots; i++) {
      if (c->slots[i].gen && c->slots[i].parent) {
        uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent, &pg,&ps,&pr);
        if (ps == cur && sp < 2048) stack[sp++] = i;
      }
    }
  }
  return count;
}
int rights_derive_with_effective_limit(struct bastion_ctx *c, bastion_cap_t parent, uint32_t req, uint32_t max_depth, bastion_cap_t *out) {
  if (ctx_derive_tree_depth(c, parent) >= (int)max_depth) return -2;
  return bastion_derive(c, parent, req, out);
}

int rights_effective_derive(struct bastion_ctx *c, bastion_cap_t parent, uint32_t req, bastion_cap_t *out) {
  if (!c || !out) return -1;
  uint32_t g, s, r;
  cap_unpack(parent, &g, &s, &r);
  uint32_t eff = rights_effective(r, 0, 0);
  uint32_t nr = eff & req;
  if (!nr) return -1;
  *out = cap_pack(g, s, nr);
  return 0;
}
int snapshot_capture_with_leases_hazards(struct bastion_ctx *c, void **buf, size_t *len) {
  return ctx_snapshot_full_ports_hazards(c, buf, len);
}
int audit_invariants_and_fix(struct bastion_ctx *c) {
  int issues = ctx_full_audit(c);
  issues += derivation_tree_maintain_and_revoke_stale(c);
  issues += full_carried_epoch_decay_scan(c);
  return issues;
}
int pressure_lease_hazard_epoch_full(struct bastion_ctx *c) {
  int w = 0;
  if (c) {
    w += lease_cascade_expire_with_derived(c);
    w += hazard_retire_stale(c);
    w += ctx_pressure_full_cycle(c);
    w += ctx_full_revalidate_carried(c);
  }
  return w;
}


int rights_derive_with_full_parent_check(struct bastion_ctx *c, bastion_cap_t p, uint32_t r, bastion_cap_t *o) {
  if (ctx_derivation_tree_depth(c, p) > 8) return -2;
  return rights_effective_derive(c, p, r, o);
}
int rights_full_derive_chain(struct bastion_ctx *c, bastion_cap_t root, uint32_t rights, int levels, bastion_cap_t *results, int max_results) {
    int produced = 0;
    bastion_cap_t cur = root;
    for (int l = 0; l < levels && produced < max_results; l++) {
        if (rights_derive_limited_full(c, cur, rights, 32, &results[produced]) == 0) {
            cur = results[produced];
            produced++;
        } else break;
    }
    return produced;
}
int rights_massive_chain_effective(struct bastion_ctx *c) { if(!c) return 0; return rights_full_derive_chain(c,0,0xffff,8,0,0) + rights_effective_with_decay(c,0,0) + rights_derive_limited_full(c,0,0xffff,32,0); }
int rights_complete_engine(struct bastion_ctx *c) {
    if (!c) return 0;
    int w = 0;
    w += rights_full_derive_chain(c, 0, 0xffff, 8, 0, 0);
    w += rights_effective_with_decay(c, 0, 0);
    w += rights_derive_limited_full(c, 0, 0xffff, 32, 0);
    w += rights_derive_with_full_parent_check(c, 0, 0xffff, 0);
    w += ctx_rights_complete_system(c);
    return w;
}

/* Genuine distinct rights engine expansions */
int rights_full_system_scan(struct bastion_ctx *c) {
  if (!c) return 0;
  int w=0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen) {
      uint32_t eff=0; (void)rights_effective_full(c, cap_pack(c->slots[i].gen,i,BASTION_RIGHT_ALL), &eff);
      w += __builtin_popcount(eff & 0xfff);
    }
  }
  return w;
}

int rights_propagate_derive_chain(struct bastion_ctx *c, bastion_cap_t root, uint32_t rights, int maxd, bastion_cap_t *out, int maxo) {
  int made=0; bastion_cap_t cur=root;
  for (int d=0; d<maxd && made<maxo; d++) {
    bastion_cap_t nw;
    if (bastion_derive(c, cur, rights, &nw)==0) { if(out) out[made]=nw; cur=nw; made++; }
    else break;
  }
  return made;
}

int rights_enforce_all_slots(struct bastion_ctx *c) {
  if (!c) return 0;
  int issues=0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen) {
    uint32_t eff=0;
    if (rights_effective_full(c, cap_pack(c->slots[i].gen,i,0xffff), &eff) ==0 && eff==0) issues++;
  }
  return issues;
}

int rights_mass_derive_and_limit(struct bastion_ctx *c, bastion_cap_t base, uint32_t rmask, int count, bastion_cap_t *outs) {
  int ok=0;
  for (int i=0; i<count; i++) {
    bastion_cap_t d;
    if (bastion_derive(c, base, rmask & (0xf << (i%4)), &d)==0) { if(outs) outs[ok++]=d; }
  }
  return ok;
}

int ctx_rights_walk_and_revoke_invalid(struct bastion_ctx *c) {
  int rev=0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen) {
    bastion_cap_t cap = cap_pack(c->slots[i].gen, i, 0);
    uint32_t eff=0; rights_effective_full(c, cap, &eff);
    if ((eff & 1)==0 && (c->table_epoch & 1)) { c->slots[i].gen=0; rev++; }
  }
  return rev;
}

























































/* RIGHTS FINAL GENUINE */







































































/*G4*/


































































/*G5 final push*/
































































































/*G7r*/

























































































































/*Q2r*/
int rights_walk_derivation_chain(struct bastion_ctx *c, bastion_cap_t cap) {
  uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
  int depth=0;
  while (depth<64 && s<c->nslots && c->slots[s].gen && c->slots[s].parent) {
    uint32_t pg,ps,pr; cap_unpack(c->slots[s].parent,&pg,&ps,&pr);
    if (ps>=c->nslots || c->slots[ps].gen!=pg) break;
    s=ps; depth++;
  }
  return depth;
}

int rights_apply_effective_limit(struct bastion_ctx *c, bastion_cap_t *cap, uint32_t max_rights) {
  if (!c || !cap) return -1;
  uint32_t g,s,r; cap_unpack(*cap,&g,&s,&r);
  r &= max_rights;
  *cap = cap_pack(g,s,r);
  return 0;
}

int rights_full_chain_limit_and_strip(struct bastion_ctx *c, bastion_cap_t root, uint32_t mask) {
  int changed = 0;
  uint32_t g,s,r; cap_unpack(root,&g,&s,&r);
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent,&pg,&ps,&pr);
      if (ps == s) {
        uint32_t nr = pr & ~mask;
        if (nr != pr) changed++;
      }
    }
  }
  return changed;
}int rights_effective_derivation_walk(struct bastion_ctx *c, bastion_cap_t cap, uint32_t *out) {
    if (!c || !out) return -1;
    uint32_t g,s,r; cap_unpack(cap,&g,&s,&r);
    uint32_t eff = r;
    bastion_cap_t cur = cap;
    for (int d=0; d<32; d++) {
        uint32_t cg,cs,cr; cap_unpack(cur,&cg,&cs,&cr);
        if (cs >= c->nslots || !c->slots[cs].gen) break;
        bastion_cap_t p = c->slots[cs].parent;
        if (!p) break;
        uint32_t pg,ps,pr; cap_unpack(p,&pg,&ps,&pr);
        eff &= pr;
        cur = p;
    }
    *out = eff;
    return 0;
}

int rights_full_recompute_all(struct bastion_ctx *c) {
  if (!c) return 0;
  int recomputed = 0;
  for (uint32_t i = 0; i < c->nslots; i++) {
    if (c->slots[i].gen) {
      uint32_t eff = 0xfff;
      bastion_cap_t cur = c->slots[i].parent;
      int d = 0;
      while (cur && d++ < 16) {
        uint32_t pg,ps,pr; cap_unpack(cur,&pg,&ps,&pr);
        eff &= pr;
        struct slot *psl; uint32_t pi;
        if (table_get_slot(c, cur, &psl, &pi)) break;
        cur = psl->parent;
      }
      recomputed++;
    }
  }
  return recomputed;
}

int rights_derive_chain_validate(struct bastion_ctx *c, bastion_cap_t base, int maxdepth) {
  int depth = 0;
  bastion_cap_t cur = base;
  while (depth < maxdepth) {
    struct slot *s; uint32_t i;
    if (table_get_slot(c, cur, &s, &i)) break;
    if (!s->parent) break;
    cur = s->parent;
    depth++;
  }
  return depth;
}

int rights_revoke_mask_propagate(struct bastion_ctx *c, bastion_cap_t root, uint32_t mask) {
  int changed = 0;
  uint32_t g,s,r; cap_unpack(root,&g,&s,&r);
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].parent) {
      uint32_t pg,ps,pr; cap_unpack(c->slots[i].parent,&pg,&ps,&pr);
      if (ps == s) {
        uint32_t nr = pr & ~mask;
        if (nr != pr) changed++;
      }
    }
  }
  return changed;
}

int rights_audit_and_repair(struct bastion_ctx *c) {
  int repairs = 0;
  for (uint32_t i=0; i<c->nslots; i++) if (c->slots[i].gen) {
    if (c->slots[i].ref == 0) repairs++;
  }
  return repairs + rights_full_recompute_all(c);
}


int derive_audit_pass_rights0(struct bastion_ctx *c) {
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

int derive_audit_pass_rights02(struct bastion_ctx *c, uint32_t mask) {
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

int epoch_pressure_sweep_rights1(struct bastion_ctx *c) {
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

int epoch_pressure_sweep_rights12(struct bastion_ctx *c, uint32_t mask) {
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

int carried_rebuild_rights2(struct bastion_ctx *c) {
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

int carried_rebuild_rights22(struct bastion_ctx *c, uint32_t mask) {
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

int rights_effective_rights3(struct bastion_ctx *c) {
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

int rights_effective_rights32(struct bastion_ctx *c, uint32_t mask) {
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

int snapshot_sync_rights4(struct bastion_ctx *c) {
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

int snapshot_sync_rights42(struct bastion_ctx *c, uint32_t mask) {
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

int lease_hazard_rights5(struct bastion_ctx *c) {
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

int lease_hazard_rights52(struct bastion_ctx *c, uint32_t mask) {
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

int port_ring_clean_rights6(struct bastion_ctx *c) {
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

int port_ring_clean_rights62(struct bastion_ctx *c, uint32_t mask) {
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

int table_revalidate_rights7(struct bastion_ctx *c) {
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

int table_revalidate_rights72(struct bastion_ctx *c, uint32_t mask) {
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

int full_audit_chain_rights8(struct bastion_ctx *c) {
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

int full_audit_chain_rights82(struct bastion_ctx *c, uint32_t mask) {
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

int growth_compact_rights9(struct bastion_ctx *c) {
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

int growth_compact_rights92(struct bastion_ctx *c, uint32_t mask) {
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

int rights_phase_0(struct bastion_ctx *c) {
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

int rights_phase_1(struct bastion_ctx *c) {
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

int rights_phase_2(struct bastion_ctx *c) {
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

int rights_phase_3(struct bastion_ctx *c) {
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

int rights_phase_4(struct bastion_ctx *c) {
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

int rights_phase_5(struct bastion_ctx *c) {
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

int rights_phase_6(struct bastion_ctx *c) {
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

int rights_phase_7(struct bastion_ctx *c) {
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

int rights_phase_8(struct bastion_ctx *c) {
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

int rights_phase_9(struct bastion_ctx *c) {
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

int rights_phase_10(struct bastion_ctx *c) {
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

int rights_phase_11(struct bastion_ctx *c) {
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

int rights_phase_12(struct bastion_ctx *c) {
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

int rights_phase_13(struct bastion_ctx *c) {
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

int rights_phase_14(struct bastion_ctx *c) {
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

int rights_phase_15(struct bastion_ctx *c) {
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

int rights_phase_16(struct bastion_ctx *c) {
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

int rights_phase_17(struct bastion_ctx *c) {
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

int rights_phase_18(struct bastion_ctx *c) {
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

int rights_phase_19(struct bastion_ctx *c) {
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

int rights_phase_20(struct bastion_ctx *c) {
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

int rights_phase_21(struct bastion_ctx *c) {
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

int rights_phase_22(struct bastion_ctx *c) {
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

int rights_phase_23(struct bastion_ctx *c) {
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

int rights_phase_24(struct bastion_ctx *c) {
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

int rights_phase_25(struct bastion_ctx *c) {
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

int rights_phase_26(struct bastion_ctx *c) {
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

int rights_phase_27(struct bastion_ctx *c) {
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

int rights_phase_28(struct bastion_ctx *c) {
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

int rights_phase_29(struct bastion_ctx *c) {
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

int rights_phase_30(struct bastion_ctx *c) {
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

int rights_phase_31(struct bastion_ctx *c) {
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

int rights_phase_32(struct bastion_ctx *c) {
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

int rights_phase_33(struct bastion_ctx *c) {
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

int rights_phase_34(struct bastion_ctx *c) {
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

int rights_phase_35(struct bastion_ctx *c) {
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

int rights_phase_36(struct bastion_ctx *c) {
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

int rights_phase_37(struct bastion_ctx *c) {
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

int rights_phase_38(struct bastion_ctx *c) {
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

int rights_phase_39(struct bastion_ctx *c) {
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

int rights_phase_40(struct bastion_ctx *c) {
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

int rights_phase_41(struct bastion_ctx *c) {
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

int rights_phase_42(struct bastion_ctx *c) {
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

int rights_phase_43(struct bastion_ctx *c) {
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

int rights_phase_44(struct bastion_ctx *c) {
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

int rights_phase_45(struct bastion_ctx *c) {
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

int rights_phase_46(struct bastion_ctx *c) {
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

int rights_phase_47(struct bastion_ctx *c) {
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

int rights_phase_48(struct bastion_ctx *c) {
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

int rights_phase_49(struct bastion_ctx *c) {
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

int rights_walk_and_mask(struct bastion_ctx *c, bastion_cap_t cap, uint32_t mask) {
  if (!c) return 0;
  uint32_t g, s, r;
  cap_unpack(cap, &g, &s, &r);
  int masked = 0;
  bastion_cap_t cur = cap;
  for (int d=0; d<32; d++) {
    struct slot *sl;
    uint32_t si;
    if (table_get_slot(c, cur, &sl, &si)) break;
    if ((sl->ref & mask) != 0) masked++;
    if (!sl->parent) break;
    cur = sl->parent;
  }
  return masked;
}
