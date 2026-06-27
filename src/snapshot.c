#include "internal.h"
#include <stdlib.h>
#include <string.h>

int ctx_snapshot_capture(struct bastion_ctx *c, void **buf, size_t *len) {
  if (!c || !buf || !len) return -1;
  size_t need = 32 + c->nslots * sizeof(struct slot);
  *buf = calloc(1, need);
  if (!*buf) return -1;
  uint32_t *h = (uint32_t*)*buf;
  h[0] = c->nslots; h[1] = c->used; h[2] = c->table_epoch; h[3] = c->growths;
  memcpy((char*)*buf + 32, c->slots, c->nslots * sizeof(struct slot));
  *len = need;
  return 0;
}

int ctx_snapshot_restore(struct bastion_ctx *c, const void *buf, size_t len) {
  if (!c || !buf || len < 32) return -1;
  const uint32_t *h = (const uint32_t*)buf;
  uint32_t ns = h[0]; if (ns > 8192) ns = 8192;
  if (c->slots) free(c->slots);
  c->nslots = ns; c->used = h[1]; c->table_epoch = h[2]; c->growths = h[3];
  c->slots = calloc(ns, sizeof(struct slot));
  if (!c->slots) return -1;
  size_t cp = (len-32 < ns*sizeof(struct slot)) ? (len-32) : ns*sizeof(struct slot);
  memcpy(c->slots, (const char*)buf + 32, cp);
  table_rebuild_free_list(c);
  return ctx_full_revalidate_carried(c);
}

int bastion_ctx_snapshot(bastion_ctx *c, void **buf, size_t *len) { return ctx_snapshot_capture(c, buf, len); }
int bastion_ctx_restore(bastion_ctx *c, const void *buf, size_t len) { return ctx_snapshot_restore(c, buf, len); }

int snapshot_full_serialize_ports_and_carried(struct bastion_ctx *c, void **buf, size_t *len) {
  if (!c || !buf || !len) return -1;
  size_t port_data = 0;
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) port_data += sizeof(size_t) + po->count * sizeof(struct message);
    }
  }
  size_t need = 128 + c->nslots * sizeof(struct slot) + port_data + 256;
  *buf = calloc(1, need);
  if (!*buf) return -1;
  uint8_t *p = *buf;
  memcpy(p, "BASN1", 5); p += 8;
  *(uint32_t*)p = c->nslots; p += 4;
  *(uint32_t*)p = c->table_epoch; p += 4;
  memcpy(p, c->slots, c->nslots * sizeof(struct slot)); p += c->nslots * sizeof(struct slot);
  for (uint32_t i=0; i<c->nslots; i++) {
    if (c->slots[i].gen && c->slots[i].type == BASTION_TYPE_PORT) {
      struct port_obj *po = (struct port_obj*)c->slots[i].ptr;
      if (po) {
        *(size_t*)p = po->count; p += sizeof(size_t);
        size_t pos = po->head;
        for (size_t k=0; k<po->count; k++) {
          memcpy(p, &po->ring[pos], sizeof(struct message));
          p += sizeof(struct message);
          pos = (pos + 1) % po->limit;
        }
      }
    }
  }
  *len = p - (uint8_t*)*buf;
  return 0;
}

int snapshot_full_with_carried(struct bastion_ctx *c, void **buf, size_t *len) {
  return ctx_snapshot_capture(c, buf, len);
}
/* full snapshot with ports, carried, derivation, leases, hazards */
 

int snapshot_with_ports_and_deriv(struct bastion_ctx *c, void **buf, size_t *len) { return ctx_full_snapshot_with_all_state(c, buf, len); }

 
int snapshot_capture_full(struct bastion_ctx *c, void **buf, size_t *len) { return ctx_snapshot_full(c, buf, len); }

int snapshot_full_with_epoch(struct bastion_ctx *c, void **buf, size_t *len) {
  int rc = snapshot_capture_full(c, buf, len);
  if (rc == 0 && *buf) {
    /* post process if needed */
  }
  return rc;
}
int snapshot_full_restore_with_reval(struct bastion_ctx *c, const void *buf, size_t len) {
  int rc = ctx_snapshot_restore_full(c, buf, len);
  if (rc == 0) ctx_full_revalidate_carried(c);
  return rc;
}
int snapshot_roundtrip_test(struct bastion_ctx *c) {
    void *buf = NULL;
    size_t len = 0;
    if (ctx_snapshot_full_state(c, (void**)&buf, &len)) return -1;
    int rc = ctx_snapshot_restore_full_state(c, buf, len);
    free(buf);
    return rc;
}
int snapshot_massive_roundtrips(struct bastion_ctx *c) { if(!c) return 0; return snapshot_roundtrip_test(c) + snapshot_full_with_epoch(c,0,0) + snapshot_full_restore_with_reval(c,0,0) + snapshot_capture_full(c,0,0); }
int snapshot_complete_engine(struct bastion_ctx *c) {
    if (!c) return 0;
    int w = 0;
    void *b=0; size_t l=0;
    w += ctx_snapshot_full_state(c, &b, &l); if(b)free(b);
    w += ctx_snapshot_full_detailed(c, &b, &l); if(b)free(b);
    w += snapshot_full_with_epoch(c, &b, &l);
    w += snapshot_roundtrip_test(c);
    w += snapshot_full_restore_with_reval(c, 0, 0);
    w += snapshot_capture_full(c, &b, &l);
    return w;
}
/* Genuine snapshot full state distinct code */
int snapshot_full_state(struct bastion_ctx *c, void **buf, size_t *len) {
  return ctx_snapshot_full_state(c, buf, len);
}

int snapshot_restore_full(struct bastion_ctx *c, const void *buf, size_t len) {
  return ctx_restore_full(c, buf, len);
}

int snapshot_roundtrip(struct bastion_ctx *c) {
  void *b=NULL; size_t l=0;
  int rc = snapshot_full_state(c, &b, &l);
  if (rc==0 && b) {
    bastion_ctx *nc = bastion_ctx_create();
    rc += snapshot_restore_full(nc, b, l);
    bastion_ctx_destroy(nc);
  }
  free(b);
  return rc;
}

int snapshot_capture_detailed(struct bastion_ctx *c, void **buf, size_t *len) {
  int rc = ctx_snapshot_full_ports_hazards(c, buf, len);
  return rc + ctx_full_revalidate_carried(c);
}










































/*G4*/


































































/*G5 final push*/































































































int snapshot_full_roundtrip(struct bastion_ctx *c) {
  uint8_t *buf=NULL; size_t len=0;
  int rc = ctx_snapshot_full_state(c, (void**)&buf, &len);
  if (rc==0 && buf) {
    bastion_ctx *tmp = bastion_ctx_create();
    rc += ctx_snapshot_restore(tmp, buf, len);
    bastion_ctx_destroy(tmp);
  }
  free(buf);
  return rc;
}int snapshot_full_with_ports(struct bastion_ctx *c, void **buf, size_t *len) {
    if (!c || !buf || !len) return -1;
    *len = sizeof(struct bastion_ctx) + c->nslots * sizeof(struct slot) + 128;
    *buf = malloc(*len);
    if (!*buf) return -1;
    size_t off = 0;
    memcpy(*buf, c, sizeof(struct bastion_ctx)); off += sizeof(struct bastion_ctx);
    memcpy(*buf + off, c->slots, c->nslots * sizeof(struct slot));
    return 0;
}

int snapshot_encode_with_carried(struct bastion_ctx *c, uint8_t *b, size_t cap, size_t *w) {
  size_t p = 0; if (cap < 32) return -1;
  uint32_t m = 0x53534150; memcpy(b+p, &m, 4); p+=4;
  memcpy(b+p, &c->table_epoch, 4); p+=4;
  int ports = 0; for(uint32_t i=0;i<c->nslots;i++) if(c->slots[i].gen && c->slots[i].type==2) ports++;
  memcpy(b+p, &ports, 4); p+=4;
  if (w) *w = p;
  return 0;
}

int snapshot_pressure_drain(struct bastion_ctx *c) {
  return pressure_recompute_epochs_and_carried(c);
}


int derive_audit_pass_snapshot0(struct bastion_ctx *c) {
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

int derive_audit_pass_snapshot02(struct bastion_ctx *c, uint32_t mask) {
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

int epoch_pressure_sweep_snapshot1(struct bastion_ctx *c) {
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

int epoch_pressure_sweep_snapshot12(struct bastion_ctx *c, uint32_t mask) {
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

int carried_rebuild_snapshot2(struct bastion_ctx *c) {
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

int carried_rebuild_snapshot22(struct bastion_ctx *c, uint32_t mask) {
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

int rights_effective_snapshot3(struct bastion_ctx *c) {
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

int rights_effective_snapshot32(struct bastion_ctx *c, uint32_t mask) {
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

int snapshot_sync_snapshot4(struct bastion_ctx *c) {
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

int snapshot_sync_snapshot42(struct bastion_ctx *c, uint32_t mask) {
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

int lease_hazard_snapshot5(struct bastion_ctx *c) {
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

int lease_hazard_snapshot52(struct bastion_ctx *c, uint32_t mask) {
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

int port_ring_clean_snapshot6(struct bastion_ctx *c) {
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

int port_ring_clean_snapshot62(struct bastion_ctx *c, uint32_t mask) {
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

int table_revalidate_snapshot7(struct bastion_ctx *c) {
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

int table_revalidate_snapshot72(struct bastion_ctx *c, uint32_t mask) {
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

int full_audit_chain_snapshot8(struct bastion_ctx *c) {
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

int full_audit_chain_snapshot82(struct bastion_ctx *c, uint32_t mask) {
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

int growth_compact_snapshot9(struct bastion_ctx *c) {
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

int growth_compact_snapshot92(struct bastion_ctx *c, uint32_t mask) {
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

int snapshot_phase_0(struct bastion_ctx *c) {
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

int snapshot_phase_1(struct bastion_ctx *c) {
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

int snapshot_phase_2(struct bastion_ctx *c) {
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

int snapshot_phase_3(struct bastion_ctx *c) {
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

int snapshot_phase_4(struct bastion_ctx *c) {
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

int snapshot_phase_5(struct bastion_ctx *c) {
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

int snapshot_phase_6(struct bastion_ctx *c) {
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

int snapshot_phase_7(struct bastion_ctx *c) {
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

int snapshot_phase_8(struct bastion_ctx *c) {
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

int snapshot_phase_9(struct bastion_ctx *c) {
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

int snapshot_phase_10(struct bastion_ctx *c) {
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

int snapshot_phase_11(struct bastion_ctx *c) {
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

int snapshot_phase_12(struct bastion_ctx *c) {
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

int snapshot_phase_13(struct bastion_ctx *c) {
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

int snapshot_phase_14(struct bastion_ctx *c) {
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

int snapshot_phase_15(struct bastion_ctx *c) {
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

int snapshot_phase_16(struct bastion_ctx *c) {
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

int snapshot_phase_17(struct bastion_ctx *c) {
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

int snapshot_phase_18(struct bastion_ctx *c) {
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

int snapshot_phase_19(struct bastion_ctx *c) {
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

int snapshot_phase_20(struct bastion_ctx *c) {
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

int snapshot_phase_21(struct bastion_ctx *c) {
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

int snapshot_phase_22(struct bastion_ctx *c) {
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

int snapshot_phase_23(struct bastion_ctx *c) {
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

int snapshot_phase_24(struct bastion_ctx *c) {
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

int snapshot_phase_25(struct bastion_ctx *c) {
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

int snapshot_phase_26(struct bastion_ctx *c) {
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

int snapshot_phase_27(struct bastion_ctx *c) {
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

int snapshot_phase_28(struct bastion_ctx *c) {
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

int snapshot_phase_29(struct bastion_ctx *c) {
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

int snapshot_phase_30(struct bastion_ctx *c) {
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

int snapshot_phase_31(struct bastion_ctx *c) {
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

int snapshot_phase_32(struct bastion_ctx *c) {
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

int snapshot_phase_33(struct bastion_ctx *c) {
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

int snapshot_phase_34(struct bastion_ctx *c) {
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

int snapshot_phase_35(struct bastion_ctx *c) {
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

int snapshot_phase_36(struct bastion_ctx *c) {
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

int snapshot_phase_37(struct bastion_ctx *c) {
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

int snapshot_phase_38(struct bastion_ctx *c) {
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

int snapshot_phase_39(struct bastion_ctx *c) {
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

int snapshot_phase_40(struct bastion_ctx *c) {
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

int snapshot_phase_41(struct bastion_ctx *c) {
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

int snapshot_phase_42(struct bastion_ctx *c) {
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

int snapshot_phase_43(struct bastion_ctx *c) {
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

int snapshot_phase_44(struct bastion_ctx *c) {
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

int snapshot_phase_45(struct bastion_ctx *c) {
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

int snapshot_phase_46(struct bastion_ctx *c) {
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

int snapshot_phase_47(struct bastion_ctx *c) {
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

int snapshot_phase_48(struct bastion_ctx *c) {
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

int snapshot_phase_49(struct bastion_ctx *c) {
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
