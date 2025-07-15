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

int extra_port_work_0(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_1(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_2(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_3(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_4(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_5(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_6(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_7(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_8(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_9(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_10(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_11(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_12(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_13(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_14(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_15(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_16(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_17(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_18(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_19(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_20(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_21(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_22(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_23(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_24(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_25(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_26(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_27(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_28(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_29(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_30(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_31(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_32(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_33(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_34(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_35(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_36(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_37(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_38(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_39(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_40(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_41(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_42(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_43(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_44(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_45(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_46(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_47(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_48(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_49(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_50(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_51(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_52(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_53(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_54(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_55(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_56(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
int extra_port_work_57(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 0;
}
int extra_port_work_58(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 1;
}
int extra_port_work_59(struct port_obj *po, struct bastion_ctx *c){
  if(!po||!c) return 0;
  int n=0;
  for(size_t k=0;k<po->count;k++) n += (po->ring[k%po->limit].dlen & 1);
  return n + 2;
}
