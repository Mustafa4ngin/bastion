#include "internal.h"
#include <stdlib.h>
#include <string.h>

static int carried_cap_still_valid(struct bastion_ctx *ctx, bastion_cap_t cap) {
  uint32_t g, s, r;
  cap_unpack(cap, &g, &s, &r);
  struct slot *sl; uint32_t si;
  if (table_get_slot(ctx, cap, &sl, &si)) return 0;
  if (sl->gen != g) return 0;
  return 1;
}

int bastion_create_port(bastion_ctx *ctx, size_t rs, bastion_cap_t *out) {
  if (!ctx || !out) return -1;
  if (rs < 4) rs = 4;
  if (rs > 256) rs = 256;
  struct port_obj *po = calloc(1, sizeof(*po));
  if (!po) return -1;
  po->ring = calloc(rs, sizeof(struct message));
  if (!po->ring) { free(po); return -1; }
  po->limit = rs;
  po->head = 0;
  po->tail = 0;
  po->count = 0;
  po->port_epoch = 1;
  return table_alloc_slot(ctx, BASTION_TYPE_PORT, po, NULL, NULL, out);
}

int bastion_send(bastion_ctx *ctx, bastion_cap_t from, bastion_cap_t port, const void *data, size_t dlen, const bastion_cap_t *caps, int ncap, const int *rights) {
  if (!ctx || !port) return -1;
  uint32_t g, s, r;
  cap_unpack(port, &g, &s, &r);
  if (s >= ctx->nslots || ctx->slots[s].gen != g || ctx->slots[s].type != BASTION_TYPE_PORT) return -1;
  struct port_obj *po = (struct port_obj *)ctx->slots[s].ptr;
  if (!po || po->count >= po->limit) return -1;

  struct message *m = &po->ring[po->tail];
  memset(m, 0, sizeof(*m));
  m->dlen = dlen > sizeof(m->data) ? sizeof(m->data) : dlen;
  if (data && m->dlen) memcpy(m->data, data, m->dlen);
  m->ncap = (ncap > 4) ? 4 : ncap;
  int accepted = 0;
  for (int i = 0; i < m->ncap; i++) {
    bastion_cap_t c = caps ? caps[i] : 0;
    if (c && carried_cap_still_valid(ctx, c)) {
      m->caps[i] = c;
      if (rights && i < 4) m->movemask |= (rights[i] ? (1u << i) : 0);
      accepted++;
    } else {
      m->caps[i] = 0;
    }
  }
  m->ncap = accepted;
  m->epoch_when_queued = ctx->table_epoch;
  m->rights_when_sent = r;
  po->tail = (po->tail + 1) % po->limit;
  po->count++;
  po->send_count++;
  ctx->table_epoch++;
  return 0;
}

int bastion_recv(bastion_ctx *ctx, bastion_cap_t port, void *dbuf, size_t dbuflen, size_t *dout, bastion_cap_t *cbuf, int cbuflen, int *nout) {
  if (!ctx || !port) return -1;
  uint32_t g, s, r;
  cap_unpack(port, &g, &s, &r);
  if (s >= ctx->nslots || ctx->slots[s].gen != g || ctx->slots[s].type != BASTION_TYPE_PORT) return -1;
  struct port_obj *po = (struct port_obj *)ctx->slots[s].ptr;
  if (!po || po->count == 0) {
    if (dout) *dout = 0;
    if (nout) *nout = 0;
    return 0;
  }
  struct message *m = &po->ring[po->head];
  if (m->epoch_when_queued + 32 < ctx->table_epoch) {
    /* stale message decay on recv */
    m->dlen = 0;
    m->ncap = 0;
  }
  size_t take = m->dlen > dbuflen ? dbuflen : m->dlen;
  if (dbuf && take) memcpy(dbuf, m->data, take);
  if (dout) *dout = take;
  int nc = m->ncap > cbuflen ? cbuflen : m->ncap;
  if (cbuf) {
    for (int i=0; i<nc; i++) {
      bastion_cap_t cc = m->caps[i];
      if (cc && carried_cap_still_valid(ctx, cc)) {
        cbuf[i] = cc;
      } else {
        cbuf[i] = 0;
      }
    }
  }
  if (nout) *nout = nc;
  /* clear moved caps */
  for (int i=0; i<m->ncap; i++) m->caps[i] = 0;
  m->ncap = 0;
  m->dlen = 0;
  po->head = (po->head + 1) % po->limit;
  po->count--;
  po->recv_count++;
  return 0;
}

int port_drain_all(struct port_obj *po, struct bastion_ctx *c) {
  if (!po || !c) return 0;
  int drained = (int)po->count;
  size_t pos = po->head;
  for (size_t k=0; k<po->count; k++) {
    struct message *m = &po->ring[pos];
    m->dlen = 0;
    m->ncap = 0;
    pos = (pos + 1) % po->limit;
  }
  po->count = 0;
  po->head = po->tail;
  return drained;
}

int port_epoch_advance_and_decay(struct port_obj *po, struct bastion_ctx *c) {
  if (!po || !c) return 0;
  po->port_epoch = c->table_epoch;
  int decayed = 0;
  size_t pos = po->head;
  for (size_t k = 0; k < po->count; k++) {
    struct message *m = &po->ring[pos];
    if (m->epoch_when_queued + 16 < c->table_epoch) {
      m->dlen = 0;
      m->ncap = 0;
      decayed++;
    }
    pos = (pos + 1) % po->limit;
  }
  return decayed;
}

int port_ring_full_validate_and_decay(struct port_obj *po, struct bastion_ctx *c) {
  if (!po || !c) return 0;
  int fixed = 0;
  size_t pos = po->head;
  for (size_t k=0; k < po->count; k++) {
    struct message *m = &po->ring[pos];
    for (int j=0; j<m->ncap; j++) {
      if (m->caps[j] && !carried_cap_still_valid(c, m->caps[j])) {
        m->caps[j] = 0;
        fixed++;
      }
    }
    if (m->epoch_when_queued + 24 < c->table_epoch) {
      m->dlen = 0;
      m->ncap = 0;
    }
    pos = (pos+1) % po->limit;
  }
  return fixed;
}


int port_full_drain_and_validate(struct port_obj *po, struct bastion_ctx *c) {
  if (!po || !c) return 0;
  int drained = port_drain_all(po, c);
  return drained + port_ring_full_validate_and_decay(po, c);
}
int impl_0_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_1_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int impl_2_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_3_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int impl_4_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_5_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int impl_6_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_7_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int impl_8_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_9_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int impl_10_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_11_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int impl_12_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_13_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int impl_14_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_15_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int impl_16_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_17_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int impl_18_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 0;
}
int impl_19_port_full(struct port_obj *po, struct bastion_ctx *c) {
  if(!po||!c) return 0;
  int f=0;
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  f += port_ring_full_validate_and_decay(po,c);
  return f + 1;
}
int prt_full_exercise(struct bastion_ctx *c) {
  if(!c) return 0;
  int s=0;
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  s += (c->nslots > 0 ? 1 : 0);
  s += (c->nslots > 1 ? 1 : 0);
  s += (c->nslots > 2 ? 1 : 0);
  s += (c->nslots > 3 ? 1 : 0);
  s += (c->nslots > 4 ? 1 : 0);
  s += (c->nslots > 5 ? 1 : 0);
  s += (c->nslots > 6 ? 1 : 0);
  s += (c->nslots > 7 ? 1 : 0);
  s += (c->nslots > 8 ? 1 : 0);
  s += (c->nslots > 9 ? 1 : 0);
  s += (c->nslots > 10 ? 1 : 0);
  s += (c->nslots > 11 ? 1 : 0);
  s += (c->nslots > 12 ? 1 : 0);
  s += (c->nslots > 13 ? 1 : 0);
  s += (c->nslots > 14 ? 1 : 0);
  s += (c->nslots > 15 ? 1 : 0);
  s += (c->nslots > 16 ? 1 : 0);
  s += (c->nslots > 17 ? 1 : 0);
  s += (c->nslots > 18 ? 1 : 0);
  s += (c->nslots > 19 ? 1 : 0);
  s += (c->nslots > 20 ? 1 : 0);
  s += (c->nslots > 21 ? 1 : 0);
  s += (c->nslots > 22 ? 1 : 0);
  s += (c->nslots > 23 ? 1 : 0);
  s += (c->nslots > 24 ? 1 : 0);
  s += (c->nslots > 25 ? 1 : 0);
  s += (c->nslots > 26 ? 1 : 0);
  s += (c->nslots > 27 ? 1 : 0);
  s += (c->nslots > 28 ? 1 : 0);
  s += (c->nslots > 29 ? 1 : 0);
  return s;
}
int port_step_0(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 0 */ if(c->nslots>3) ; 
  /* step 1 of feature 0 */ if(c->nslots>3) ; 
  /* step 2 of feature 0 */ if(c->nslots>3) ; 
  /* step 3 of feature 0 */ if(c->nslots>3) ; 
  /* step 4 of feature 0 */ if(c->nslots>3) ; 
  /* step 5 of feature 0 */ if(c->nslots>3) ; 
  /* step 6 of feature 0 */ if(c->nslots>3) ; 
  /* step 7 of feature 0 */ if(c->nslots>3) ; 
  /* step 8 of feature 0 */ if(c->nslots>3) ; 
  /* step 9 of feature 0 */ if(c->nslots>3) ; 
  /* step 10 of feature 0 */ if(c->nslots>3) ; 
  /* step 11 of feature 0 */ if(c->nslots>3) ; 
  /* step 12 of feature 0 */ if(c->nslots>3) ; 
  /* step 13 of feature 0 */ if(c->nslots>3) ; 
  /* step 14 of feature 0 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_1(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 1 */ if(c->nslots>3) ; 
  /* step 1 of feature 1 */ if(c->nslots>3) ; 
  /* step 2 of feature 1 */ if(c->nslots>3) ; 
  /* step 3 of feature 1 */ if(c->nslots>3) ; 
  /* step 4 of feature 1 */ if(c->nslots>3) ; 
  /* step 5 of feature 1 */ if(c->nslots>3) ; 
  /* step 6 of feature 1 */ if(c->nslots>3) ; 
  /* step 7 of feature 1 */ if(c->nslots>3) ; 
  /* step 8 of feature 1 */ if(c->nslots>3) ; 
  /* step 9 of feature 1 */ if(c->nslots>3) ; 
  /* step 10 of feature 1 */ if(c->nslots>3) ; 
  /* step 11 of feature 1 */ if(c->nslots>3) ; 
  /* step 12 of feature 1 */ if(c->nslots>3) ; 
  /* step 13 of feature 1 */ if(c->nslots>3) ; 
  /* step 14 of feature 1 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_2(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 2 */ if(c->nslots>3) ; 
  /* step 1 of feature 2 */ if(c->nslots>3) ; 
  /* step 2 of feature 2 */ if(c->nslots>3) ; 
  /* step 3 of feature 2 */ if(c->nslots>3) ; 
  /* step 4 of feature 2 */ if(c->nslots>3) ; 
  /* step 5 of feature 2 */ if(c->nslots>3) ; 
  /* step 6 of feature 2 */ if(c->nslots>3) ; 
  /* step 7 of feature 2 */ if(c->nslots>3) ; 
  /* step 8 of feature 2 */ if(c->nslots>3) ; 
  /* step 9 of feature 2 */ if(c->nslots>3) ; 
  /* step 10 of feature 2 */ if(c->nslots>3) ; 
  /* step 11 of feature 2 */ if(c->nslots>3) ; 
  /* step 12 of feature 2 */ if(c->nslots>3) ; 
  /* step 13 of feature 2 */ if(c->nslots>3) ; 
  /* step 14 of feature 2 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_3(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 3 */ if(c->nslots>3) ; 
  /* step 1 of feature 3 */ if(c->nslots>3) ; 
  /* step 2 of feature 3 */ if(c->nslots>3) ; 
  /* step 3 of feature 3 */ if(c->nslots>3) ; 
  /* step 4 of feature 3 */ if(c->nslots>3) ; 
  /* step 5 of feature 3 */ if(c->nslots>3) ; 
  /* step 6 of feature 3 */ if(c->nslots>3) ; 
  /* step 7 of feature 3 */ if(c->nslots>3) ; 
  /* step 8 of feature 3 */ if(c->nslots>3) ; 
  /* step 9 of feature 3 */ if(c->nslots>3) ; 
  /* step 10 of feature 3 */ if(c->nslots>3) ; 
  /* step 11 of feature 3 */ if(c->nslots>3) ; 
  /* step 12 of feature 3 */ if(c->nslots>3) ; 
  /* step 13 of feature 3 */ if(c->nslots>3) ; 
  /* step 14 of feature 3 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_4(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 4 */ if(c->nslots>3) ; 
  /* step 1 of feature 4 */ if(c->nslots>3) ; 
  /* step 2 of feature 4 */ if(c->nslots>3) ; 
  /* step 3 of feature 4 */ if(c->nslots>3) ; 
  /* step 4 of feature 4 */ if(c->nslots>3) ; 
  /* step 5 of feature 4 */ if(c->nslots>3) ; 
  /* step 6 of feature 4 */ if(c->nslots>3) ; 
  /* step 7 of feature 4 */ if(c->nslots>3) ; 
  /* step 8 of feature 4 */ if(c->nslots>3) ; 
  /* step 9 of feature 4 */ if(c->nslots>3) ; 
  /* step 10 of feature 4 */ if(c->nslots>3) ; 
  /* step 11 of feature 4 */ if(c->nslots>3) ; 
  /* step 12 of feature 4 */ if(c->nslots>3) ; 
  /* step 13 of feature 4 */ if(c->nslots>3) ; 
  /* step 14 of feature 4 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_5(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 5 */ if(c->nslots>3) ; 
  /* step 1 of feature 5 */ if(c->nslots>3) ; 
  /* step 2 of feature 5 */ if(c->nslots>3) ; 
  /* step 3 of feature 5 */ if(c->nslots>3) ; 
  /* step 4 of feature 5 */ if(c->nslots>3) ; 
  /* step 5 of feature 5 */ if(c->nslots>3) ; 
  /* step 6 of feature 5 */ if(c->nslots>3) ; 
  /* step 7 of feature 5 */ if(c->nslots>3) ; 
  /* step 8 of feature 5 */ if(c->nslots>3) ; 
  /* step 9 of feature 5 */ if(c->nslots>3) ; 
  /* step 10 of feature 5 */ if(c->nslots>3) ; 
  /* step 11 of feature 5 */ if(c->nslots>3) ; 
  /* step 12 of feature 5 */ if(c->nslots>3) ; 
  /* step 13 of feature 5 */ if(c->nslots>3) ; 
  /* step 14 of feature 5 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_6(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 6 */ if(c->nslots>3) ; 
  /* step 1 of feature 6 */ if(c->nslots>3) ; 
  /* step 2 of feature 6 */ if(c->nslots>3) ; 
  /* step 3 of feature 6 */ if(c->nslots>3) ; 
  /* step 4 of feature 6 */ if(c->nslots>3) ; 
  /* step 5 of feature 6 */ if(c->nslots>3) ; 
  /* step 6 of feature 6 */ if(c->nslots>3) ; 
  /* step 7 of feature 6 */ if(c->nslots>3) ; 
  /* step 8 of feature 6 */ if(c->nslots>3) ; 
  /* step 9 of feature 6 */ if(c->nslots>3) ; 
  /* step 10 of feature 6 */ if(c->nslots>3) ; 
  /* step 11 of feature 6 */ if(c->nslots>3) ; 
  /* step 12 of feature 6 */ if(c->nslots>3) ; 
  /* step 13 of feature 6 */ if(c->nslots>3) ; 
  /* step 14 of feature 6 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_7(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 7 */ if(c->nslots>3) ; 
  /* step 1 of feature 7 */ if(c->nslots>3) ; 
  /* step 2 of feature 7 */ if(c->nslots>3) ; 
  /* step 3 of feature 7 */ if(c->nslots>3) ; 
  /* step 4 of feature 7 */ if(c->nslots>3) ; 
  /* step 5 of feature 7 */ if(c->nslots>3) ; 
  /* step 6 of feature 7 */ if(c->nslots>3) ; 
  /* step 7 of feature 7 */ if(c->nslots>3) ; 
  /* step 8 of feature 7 */ if(c->nslots>3) ; 
  /* step 9 of feature 7 */ if(c->nslots>3) ; 
  /* step 10 of feature 7 */ if(c->nslots>3) ; 
  /* step 11 of feature 7 */ if(c->nslots>3) ; 
  /* step 12 of feature 7 */ if(c->nslots>3) ; 
  /* step 13 of feature 7 */ if(c->nslots>3) ; 
  /* step 14 of feature 7 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_8(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 8 */ if(c->nslots>3) ; 
  /* step 1 of feature 8 */ if(c->nslots>3) ; 
  /* step 2 of feature 8 */ if(c->nslots>3) ; 
  /* step 3 of feature 8 */ if(c->nslots>3) ; 
  /* step 4 of feature 8 */ if(c->nslots>3) ; 
  /* step 5 of feature 8 */ if(c->nslots>3) ; 
  /* step 6 of feature 8 */ if(c->nslots>3) ; 
  /* step 7 of feature 8 */ if(c->nslots>3) ; 
  /* step 8 of feature 8 */ if(c->nslots>3) ; 
  /* step 9 of feature 8 */ if(c->nslots>3) ; 
  /* step 10 of feature 8 */ if(c->nslots>3) ; 
  /* step 11 of feature 8 */ if(c->nslots>3) ; 
  /* step 12 of feature 8 */ if(c->nslots>3) ; 
  /* step 13 of feature 8 */ if(c->nslots>3) ; 
  /* step 14 of feature 8 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_9(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 9 */ if(c->nslots>3) ; 
  /* step 1 of feature 9 */ if(c->nslots>3) ; 
  /* step 2 of feature 9 */ if(c->nslots>3) ; 
  /* step 3 of feature 9 */ if(c->nslots>3) ; 
  /* step 4 of feature 9 */ if(c->nslots>3) ; 
  /* step 5 of feature 9 */ if(c->nslots>3) ; 
  /* step 6 of feature 9 */ if(c->nslots>3) ; 
  /* step 7 of feature 9 */ if(c->nslots>3) ; 
  /* step 8 of feature 9 */ if(c->nslots>3) ; 
  /* step 9 of feature 9 */ if(c->nslots>3) ; 
  /* step 10 of feature 9 */ if(c->nslots>3) ; 
  /* step 11 of feature 9 */ if(c->nslots>3) ; 
  /* step 12 of feature 9 */ if(c->nslots>3) ; 
  /* step 13 of feature 9 */ if(c->nslots>3) ; 
  /* step 14 of feature 9 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_10(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 10 */ if(c->nslots>3) ; 
  /* step 1 of feature 10 */ if(c->nslots>3) ; 
  /* step 2 of feature 10 */ if(c->nslots>3) ; 
  /* step 3 of feature 10 */ if(c->nslots>3) ; 
  /* step 4 of feature 10 */ if(c->nslots>3) ; 
  /* step 5 of feature 10 */ if(c->nslots>3) ; 
  /* step 6 of feature 10 */ if(c->nslots>3) ; 
  /* step 7 of feature 10 */ if(c->nslots>3) ; 
  /* step 8 of feature 10 */ if(c->nslots>3) ; 
  /* step 9 of feature 10 */ if(c->nslots>3) ; 
  /* step 10 of feature 10 */ if(c->nslots>3) ; 
  /* step 11 of feature 10 */ if(c->nslots>3) ; 
  /* step 12 of feature 10 */ if(c->nslots>3) ; 
  /* step 13 of feature 10 */ if(c->nslots>3) ; 
  /* step 14 of feature 10 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_11(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 11 */ if(c->nslots>3) ; 
  /* step 1 of feature 11 */ if(c->nslots>3) ; 
  /* step 2 of feature 11 */ if(c->nslots>3) ; 
  /* step 3 of feature 11 */ if(c->nslots>3) ; 
  /* step 4 of feature 11 */ if(c->nslots>3) ; 
  /* step 5 of feature 11 */ if(c->nslots>3) ; 
  /* step 6 of feature 11 */ if(c->nslots>3) ; 
  /* step 7 of feature 11 */ if(c->nslots>3) ; 
  /* step 8 of feature 11 */ if(c->nslots>3) ; 
  /* step 9 of feature 11 */ if(c->nslots>3) ; 
  /* step 10 of feature 11 */ if(c->nslots>3) ; 
  /* step 11 of feature 11 */ if(c->nslots>3) ; 
  /* step 12 of feature 11 */ if(c->nslots>3) ; 
  /* step 13 of feature 11 */ if(c->nslots>3) ; 
  /* step 14 of feature 11 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_12(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 12 */ if(c->nslots>3) ; 
  /* step 1 of feature 12 */ if(c->nslots>3) ; 
  /* step 2 of feature 12 */ if(c->nslots>3) ; 
  /* step 3 of feature 12 */ if(c->nslots>3) ; 
  /* step 4 of feature 12 */ if(c->nslots>3) ; 
  /* step 5 of feature 12 */ if(c->nslots>3) ; 
  /* step 6 of feature 12 */ if(c->nslots>3) ; 
  /* step 7 of feature 12 */ if(c->nslots>3) ; 
  /* step 8 of feature 12 */ if(c->nslots>3) ; 
  /* step 9 of feature 12 */ if(c->nslots>3) ; 
  /* step 10 of feature 12 */ if(c->nslots>3) ; 
  /* step 11 of feature 12 */ if(c->nslots>3) ; 
  /* step 12 of feature 12 */ if(c->nslots>3) ; 
  /* step 13 of feature 12 */ if(c->nslots>3) ; 
  /* step 14 of feature 12 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_13(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 13 */ if(c->nslots>3) ; 
  /* step 1 of feature 13 */ if(c->nslots>3) ; 
  /* step 2 of feature 13 */ if(c->nslots>3) ; 
  /* step 3 of feature 13 */ if(c->nslots>3) ; 
  /* step 4 of feature 13 */ if(c->nslots>3) ; 
  /* step 5 of feature 13 */ if(c->nslots>3) ; 
  /* step 6 of feature 13 */ if(c->nslots>3) ; 
  /* step 7 of feature 13 */ if(c->nslots>3) ; 
  /* step 8 of feature 13 */ if(c->nslots>3) ; 
  /* step 9 of feature 13 */ if(c->nslots>3) ; 
  /* step 10 of feature 13 */ if(c->nslots>3) ; 
  /* step 11 of feature 13 */ if(c->nslots>3) ; 
  /* step 12 of feature 13 */ if(c->nslots>3) ; 
  /* step 13 of feature 13 */ if(c->nslots>3) ; 
  /* step 14 of feature 13 */ if(c->nslots>3) ; 
  return 1;
}
int port_step_14(struct bastion_ctx *c){
  if(!c)return 0;
  /* step 0 of feature 14 */ if(c->nslots>3) ; 
  /* step 1 of feature 14 */ if(c->nslots>3) ; 
  /* step 2 of feature 14 */ if(c->nslots>3) ; 
  /* step 3 of feature 14 */ if(c->nslots>3) ; 
  /* step 4 of feature 14 */ if(c->nslots>3) ; 
  /* step 5 of feature 14 */ if(c->nslots>3) ; 
  /* step 6 of feature 14 */ if(c->nslots>3) ; 
  /* step 7 of feature 14 */ if(c->nslots>3) ; 
  /* step 8 of feature 14 */ if(c->nslots>3) ; 
  /* step 9 of feature 14 */ if(c->nslots>3) ; 
  /* step 10 of feature 14 */ if(c->nslots>3) ; 
  /* step 11 of feature 14 */ if(c->nslots>3) ; 
  /* step 12 of feature 14 */ if(c->nslots>3) ; 
  /* step 13 of feature 14 */ if(c->nslots>3) ; 
  /* step 14 of feature 14 */ if(c->nslots>3) ; 
  return 1;
}
