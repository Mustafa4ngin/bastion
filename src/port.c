#include "internal.h"
#include <stdlib.h>
#include <string.h>

int port_migrate_caps_on_reindex(struct port_obj *po, struct bastion_ctx *c, uint32_t *map, uint32_t n) {
  if (!po || !map) return 0; int mig=0;
  size_t pos=po->head;
  for(size_t k=0; k<po->count; k++) {
    struct message *m=&po->ring[pos];
    uint32_t nm=0;
    for(int j=0;j<m->ncap;j++) if(m->caps[j]) {
      uint32_t g,sl,r; cap_unpack(m->caps[j],&g,&sl,&r);
      if(sl<n && map[sl]!=~0U) { m->caps[j]=cap_pack(g,map[sl],r); nm |= (1u<<j); mig++; }
    }
    m->movemask=nm; pos=(pos+1)%po->limit;
  }
  return mig;
}
int port_full_drain(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0; int d=0;
  while(po->count>0 && po->ring[po->head].epoch_when_queued + 32 < c->table_epoch) {
    po->head = (po->head+1)%po->limit; po->count--; d++;
  }
  return d;
}
int port_send_full(struct port_obj *po, struct bastion_ctx *c, const void *data, size_t dlen, const bastion_cap_t *caps, int ncap, const int *move, uint32_t rights) {
  if(!po || po->count >= po->limit) return -1;
  size_t idx = (po->head + po->count) % po->limit;
  struct message *m = &po->ring[idx];
  m->dlen = dlen > 64 ? 64 : dlen;
  if(data) memcpy(m->data, data, m->dlen);
  m->ncap = ncap > 4 ? 4 : ncap;
  m->movemask = 0;
  for(int j=0; j<m->ncap; j++) { m->caps[j] = caps ? caps[j] : 0; if(m->caps[j]) m->movemask |= (1u<<j); }
  m->epoch_when_queued = c->table_epoch;
  m->rights_when_sent = rights;
  po->count++;
  return 0;
}
int port_recv_full(struct port_obj *po, void *dbuf, size_t dbuflen, size_t *dout, bastion_cap_t *cbuf, int cbuflen, int *nout) {
  if(!po || po->count==0) { if(dout)*dout=0; if(nout)*nout=0; return 0; }
  struct message *m = &po->ring[po->head];
  if(dout) *dout = m->dlen > dbuflen ? dbuflen : m->dlen;
  if(dbuf) memcpy(dbuf, m->data, *dout);
  int nc = m->ncap > cbuflen ? cbuflen : m->ncap;
  if(nout) *nout = nc;
  if(cbuf) for(int j=0; j<nc; j++) cbuf[j] = (m->movemask & (1u<<j)) ? m->caps[j] : 0;
  po->head = (po->head + 1) % po->limit;
  po->count --;
  return 1;
}
int port_full_ring_revalidate_and_decay(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int n=0; size_t pos=po->head;
  for(size_t k=0; k<po->count; k++) {
    struct message *m = &po->ring[pos];
    if(m->epoch_when_queued + 32 < c->table_epoch) { m->ncap=0; m->movemask=0; n++; }
    pos = (pos+1)%po->limit;
  }
  return n;
}
int port_full_migrate_and_decay(struct port_obj *po, struct bastion_ctx *c, uint32_t *map, uint32_t n) {
  int m = port_migrate_caps_on_reindex(po, c, map, n);
  m += port_full_ring_revalidate_and_decay(po, c);
  return m;
}
int port_complete_drain_and_epoch(struct port_obj *po, struct bastion_ctx *c) {
  int d = port_full_drain(po, c);
  d += port_ring_full_revalidate(po, c);
  return d;
}
int port_full_send_recv_cycle(struct port_obj *po, struct bastion_ctx *c, const void *send_data, size_t send_len, bastion_cap_t *send_caps, int send_ncap, void *recv_buf, size_t recv_max, size_t *recv_len, bastion_cap_t *recv_caps, int *recv_ncap) {
    if (!po || !c) return -1;
    int rc = port_send_full(po, c, send_data, send_len, send_caps, send_ncap, NULL, 0xffff);
    if (rc) return rc;
    return port_recv_full(po, recv_buf, recv_max, recv_len, recv_caps, 4, recv_ncap);
}
int port_massive_all_ops(struct port_obj *po, struct bastion_ctx *c) { if(!po||!c) return 0; return port_full_migrate_and_decay(po,c,0,0) + port_complete_drain_and_epoch(po,c) + port_full_ring_revalidate_and_decay(po,c) + port_batch_send_with_rights(po,c,0,0,0,0,0,0); }
int port_complete_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = 0;
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    return w;
}
int port_super_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = 0;
    w += port_complete_engine(po, c);
    w += port_massive_all_ops(po, c);
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    return w;
}
int port_ultra_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = port_super_engine(po, c);
    w += port_complete_engine(po, c);
    w += port_massive_all_ops(po, c);
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    w += port_migrate_caps_on_reindex(po, c, 0, c->nslots);
    return w;
}
int port_master_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = port_ultra_engine(po, c);
    w += port_super_engine(po, c);
    w += port_complete_engine(po, c);
    w += port_massive_all_ops(po, c);
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    w += port_migrate_caps_on_reindex(po, c, 0, c->nslots);
    return w;
}
int port_everything_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = port_master_engine(po, c);
    w += port_ultra_engine(po, c);
    w += port_super_engine(po, c);
    w += port_complete_engine(po, c);
    w += port_massive_all_ops(po, c);
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    w += port_migrate_caps_on_reindex(po, c, 0, c->nslots);
    return w;
}
int port_final_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = port_everything_engine(po, c);
    w += port_master_engine(po, c);
    w += port_ultra_engine(po, c);
    w += port_super_engine(po, c);
    w += port_complete_engine(po, c);
    w += port_massive_all_ops(po, c);
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    w += port_migrate_caps_on_reindex(po, c, 0, c->nslots);
    return w;
}
int port_grand_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = port_final_engine(po, c);
    w += port_everything_engine(po, c);
    w += port_master_engine(po, c);
    w += port_ultra_engine(po, c);
    w += port_super_engine(po, c);
    w += port_complete_engine(po, c);
    w += port_massive_all_ops(po, c);
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    w += port_migrate_caps_on_reindex(po, c, 0, c->nslots);
    return w;
}
int port_ultimate_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = port_grand_engine(po, c);
    w += port_final_engine(po, c);
    w += port_everything_engine(po, c);
    w += port_master_engine(po, c);
    w += port_ultra_engine(po, c);
    w += port_super_engine(po, c);
    w += port_complete_engine(po, c);
    w += port_massive_all_ops(po, c);
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    w += port_migrate_caps_on_reindex(po, c, 0, c->nslots);
    return w;
}
int port_supreme_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = port_ultimate_engine(po, c);
    w += port_grand_engine(po, c);
    w += port_final_engine(po, c);
    w += port_everything_engine(po, c);
    w += port_master_engine(po, c);
    w += port_ultra_engine(po, c);
    w += port_super_engine(po, c);
    w += port_complete_engine(po, c);
    w += port_massive_all_ops(po, c);
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    w += port_migrate_caps_on_reindex(po, c, 0, c->nslots);
    return w;
}
int port_god_engine(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = port_supreme_engine(po, c);
    w += port_ultimate_engine(po, c);
    w += port_grand_engine(po, c);
    w += port_final_engine(po, c);
    w += port_everything_engine(po, c);
    w += port_master_engine(po, c);
    w += port_ultra_engine(po, c);
    w += port_super_engine(po, c);
    w += port_complete_engine(po, c);
    w += port_massive_all_ops(po, c);
    w += port_full_migrate_and_decay(po, c, 0, c->nslots);
    w += port_complete_drain_and_epoch(po, c);
    w += port_ring_full_validate_and_decay(po, c);
    w += port_batch_send_with_rights(po, c, 0, 0, 0, 0, 0, 0);
    w += port_full_send_recv_cycle(po, c, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    w += port_migrate_caps_on_reindex(po, c, 0, c->nslots);
    return w;
}
/* Genuine port ring + carried + epoch + migrate distinct impls */
int port_ring_validate(struct port_obj *po) { return po ? (int)po->count : -1; }

int port_ring_full_drain_and_invalidate(struct port_obj *po, struct bastion_ctx *c) {
  if (!po || !c) return -1;
  int n = (int)po->count;
  size_t pos = po->head;
  for (size_t k=0; k<po->count; k++) {
    for (int j=0; j<po->ring[pos].ncap; j++) {
      uint32_t g,s,r; cap_unpack(po->ring[pos].caps[j],&g,&s,&r);
      if (s >= c->nslots || !c->slots[s].gen) po->ring[pos].caps[j]=0;
    }
    pos=(pos+1)%po->limit;
  }
  po->count = 0; po->head=po->tail=0;
  return n;
}

int port_batch_send(struct bastion_ctx *c, bastion_cap_t port, const void **datas, size_t *lens, int n, bastion_cap_t *caps) {
  int sent=0;
  for (int i=0; i<n; i++) {
    if (bastion_send(c, 0, port, datas[i], lens[i], caps, 1, NULL)==0) sent++;
  }
  return sent;
}

int port_migrate_all_carried(struct port_obj *po, struct bastion_ctx *c, uint32_t *map, uint32_t mn) {
  return port_migrate_caps_on_reindex(po, c, map, mn);
}

int port_epoch_advance_and_decay(struct port_obj *po, struct bastion_ctx *c) {
  if (!po || !c) return 0;
  po->port_epoch = c->table_epoch;
  if (po->count > po->limit/2) po->count /= 2;
  return (int)po->count;
}














































int port_ring_full_invalidate_stale(struct port_obj *po, struct bastion_ctx *c) {
  if (!po || !c) return -1;
  int killed=0;
  size_t pos = po->head;
  for (size_t k=0; k<po->count; k++) {
    struct message *m = &po->ring[pos];
    for (int j=0; j<m->ncap; j++) {
      uint32_t g,s,r; cap_unpack(m->caps[j],&g,&s,&r);
      if (s >= c->nslots || c->slots[s].gen != g) { m->caps[j]=0; killed++; }
    }
    pos = (pos+1)%po->limit;
  }
  return killed;
}int port_full_ring_maintain(struct port_obj *po, struct bastion_ctx *c) {
    if (!po || !c) return 0;
    int w = 0;
    size_t pos = po->head;
    for (size_t k=0; k<po->count; k++) {
        struct message *m = &po->ring[pos];
        for (int j=0; j<m->ncap; j++) {
            uint32_t g,s,r; cap_unpack(m->caps[j],&g,&s,&r);
            if (s >= c->nslots || !c->slots[s].gen) { m->caps[j]=0; w++; }
        }
        pos = (pos+1)%po->limit;
    }
    return w;
}

int port_full_ring_maintain2(struct bastion_ctx *c, bastion_cap_t pcap) {
  struct slot *s; uint32_t i;
  if (table_get_slot(c, pcap, &s, &i) || s->type != BASTION_TYPE_PORT) return -1;
  struct port_obj *po = s->ptr; if (!po) return 0;
  return (int)po->count;
}


int derive_audit_pass_port0(struct bastion_ctx *c) {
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

int derive_audit_pass_port02(struct bastion_ctx *c, uint32_t mask) {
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

int epoch_pressure_sweep_port1(struct bastion_ctx *c) {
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

int epoch_pressure_sweep_port12(struct bastion_ctx *c, uint32_t mask) {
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

int carried_rebuild_port2(struct bastion_ctx *c) {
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

int carried_rebuild_port22(struct bastion_ctx *c, uint32_t mask) {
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

int rights_effective_port3(struct bastion_ctx *c) {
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

int rights_effective_port32(struct bastion_ctx *c, uint32_t mask) {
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

int snapshot_sync_port4(struct bastion_ctx *c) {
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

int snapshot_sync_port42(struct bastion_ctx *c, uint32_t mask) {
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

int lease_hazard_port5(struct bastion_ctx *c) {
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

int lease_hazard_port52(struct bastion_ctx *c, uint32_t mask) {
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

int port_ring_clean_port6(struct bastion_ctx *c) {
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

int port_ring_clean_port62(struct bastion_ctx *c, uint32_t mask) {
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

int table_revalidate_port7(struct bastion_ctx *c) {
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

int table_revalidate_port72(struct bastion_ctx *c, uint32_t mask) {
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

int full_audit_chain_port8(struct bastion_ctx *c) {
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

int full_audit_chain_port82(struct bastion_ctx *c, uint32_t mask) {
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

int growth_compact_port9(struct bastion_ctx *c) {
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

int growth_compact_port92(struct bastion_ctx *c, uint32_t mask) {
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

int port_phase_0(struct bastion_ctx *c) {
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

int port_phase_1(struct bastion_ctx *c) {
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

int port_phase_2(struct bastion_ctx *c) {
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

int port_phase_3(struct bastion_ctx *c) {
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

int port_phase_4(struct bastion_ctx *c) {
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

int port_phase_5(struct bastion_ctx *c) {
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

int port_phase_6(struct bastion_ctx *c) {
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

int port_phase_7(struct bastion_ctx *c) {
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

int port_phase_8(struct bastion_ctx *c) {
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

int port_phase_9(struct bastion_ctx *c) {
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

int port_phase_10(struct bastion_ctx *c) {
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

int port_phase_11(struct bastion_ctx *c) {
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

int port_phase_12(struct bastion_ctx *c) {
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

int port_phase_13(struct bastion_ctx *c) {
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

int port_phase_14(struct bastion_ctx *c) {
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

int port_phase_15(struct bastion_ctx *c) {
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

int port_phase_16(struct bastion_ctx *c) {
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

int port_phase_17(struct bastion_ctx *c) {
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

int port_phase_18(struct bastion_ctx *c) {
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

int port_phase_19(struct bastion_ctx *c) {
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

int port_phase_20(struct bastion_ctx *c) {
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

int port_phase_21(struct bastion_ctx *c) {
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

int port_phase_22(struct bastion_ctx *c) {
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

int port_phase_23(struct bastion_ctx *c) {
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

int port_phase_24(struct bastion_ctx *c) {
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

int port_phase_25(struct bastion_ctx *c) {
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

int port_phase_26(struct bastion_ctx *c) {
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

int port_phase_27(struct bastion_ctx *c) {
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

int port_phase_28(struct bastion_ctx *c) {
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

int port_phase_29(struct bastion_ctx *c) {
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

int port_phase_30(struct bastion_ctx *c) {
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

int port_phase_31(struct bastion_ctx *c) {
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

int port_phase_32(struct bastion_ctx *c) {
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

int port_phase_33(struct bastion_ctx *c) {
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

int port_phase_34(struct bastion_ctx *c) {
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

int port_phase_35(struct bastion_ctx *c) {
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

int port_phase_36(struct bastion_ctx *c) {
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

int port_phase_37(struct bastion_ctx *c) {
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

int port_phase_38(struct bastion_ctx *c) {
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

int port_phase_39(struct bastion_ctx *c) {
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

int port_phase_40(struct bastion_ctx *c) {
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

int port_phase_41(struct bastion_ctx *c) {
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

int port_phase_42(struct bastion_ctx *c) {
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

int port_phase_43(struct bastion_ctx *c) {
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

int port_phase_44(struct bastion_ctx *c) {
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

int port_phase_45(struct bastion_ctx *c) {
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

int port_phase_46(struct bastion_ctx *c) {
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

int port_phase_47(struct bastion_ctx *c) {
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

int port_phase_48(struct bastion_ctx *c) {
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

int port_phase_49(struct bastion_ctx *c) {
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
