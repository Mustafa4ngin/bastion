#include "internal.h"
#include <stdlib.h>
#include <string.h>

int bastion_create_port(bastion_ctx *ctx, size_t rs, bastion_cap_t *out) {
  if (!ctx || !out) return -1;
  if (rs < 4) rs = 4;
  struct port_obj *po = calloc(1, sizeof(*po));
  if (!po) return -1;
  po->ring = calloc(rs, sizeof(struct message));
  if (!po->ring) { free(po); return -1; }
  po->limit = rs;
  po->port_epoch = ctx->table_epoch;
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
  m->dlen = dlen > sizeof(m->data) ? sizeof(m->data) : dlen;
  if (data && m->dlen) memcpy(m->data, data, m->dlen);
  m->ncap = ncap > 4 ? 4 : ncap;
  for (int i=0; i < m->ncap; i++) {
    m->caps[i] = caps ? caps[i] : 0;
    if (rights && i < ncap) m->caps[i] = (m->caps[i] & ~0xffffULL) | (rights[i] & 0xffff);
  }
  m->movemask = 0;
  m->epoch_when_queued = ctx->table_epoch;
  m->rights_when_sent = r;
  po->tail = (po->tail + 1) % po->limit;
  po->count++;
  po->send_count++;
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
  size_t take = m->dlen > dbuflen ? dbuflen : m->dlen;
  if (dbuf && take) memcpy(dbuf, m->data, take);
  if (dout) *dout = take;
  int nc = m->ncap > cbuflen ? cbuflen : m->ncap;
  if (cbuf) {
    for (int i=0; i<nc; i++) cbuf[i] = m->caps[i];
  }
  if (nout) *nout = nc;
  po->head = (po->head + 1) % po->limit;
  po->count--;
  po->recv_count++;
  return 0;
}
