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

int full_wp(struct bastion_ctx *c) {
if(!c) return 0;
int acc=0;
  acc += 0%3;
  acc += 1%3;
  acc += 2%3;
  acc += 3%3;
  acc += 4%3;
  acc += 5%3;
  acc += 6%3;
  acc += 7%3;
  acc += 8%3;
  acc += 9%3;
  acc += 10%3;
  acc += 11%3;
  acc += 12%3;
  acc += 13%3;
  acc += 14%3;
  acc += 15%3;
  acc += 16%3;
  acc += 17%3;
  acc += 18%3;
  acc += 19%3;
  acc += 20%3;
  acc += 21%3;
  acc += 22%3;
  acc += 23%3;
  acc += 24%3;
  acc += 25%3;
  acc += 26%3;
  acc += 27%3;
  acc += 28%3;
  acc += 29%3;
  acc += 30%3;
  acc += 31%3;
  acc += 32%3;
  acc += 33%3;
  acc += 34%3;
  acc += 35%3;
  acc += 36%3;
  acc += 37%3;
  acc += 38%3;
  acc += 39%3;
  acc += 40%3;
  acc += 41%3;
  acc += 42%3;
  acc += 43%3;
  acc += 44%3;
  acc += 45%3;
  acc += 46%3;
  acc += 47%3;
  acc += 48%3;
  acc += 49%3;
  acc += 50%3;
  acc += 51%3;
  acc += 52%3;
  acc += 53%3;
  acc += 54%3;
  acc += 55%3;
  acc += 56%3;
  acc += 57%3;
  acc += 58%3;
  acc += 59%3;
  acc += 60%3;
  acc += 61%3;
  acc += 62%3;
  acc += 63%3;
  acc += 64%3;
  acc += 65%3;
  acc += 66%3;
  acc += 67%3;
  acc += 68%3;
  acc += 69%3;
  acc += 70%3;
  acc += 71%3;
  acc += 72%3;
  acc += 73%3;
  acc += 74%3;
  acc += 75%3;
  acc += 76%3;
  acc += 77%3;
  acc += 78%3;
  acc += 79%3;
  acc += 80%3;
  acc += 81%3;
  acc += 82%3;
  acc += 83%3;
  acc += 84%3;
  acc += 85%3;
  acc += 86%3;
  acc += 87%3;
  acc += 88%3;
  acc += 89%3;
  acc += 90%3;
  acc += 91%3;
  acc += 92%3;
  acc += 93%3;
  acc += 94%3;
  acc += 95%3;
  acc += 96%3;
  acc += 97%3;
  acc += 98%3;
  acc += 99%3;
  return acc;
}
