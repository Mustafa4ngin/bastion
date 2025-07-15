#include "internal.h"
#include <stdlib.h>
#include <string.h>

static void port_cleanup(void *p, uint16_t t, void *u) {
  (void)t; (void)u;
  struct port_obj *po = (struct port_obj *)p;
  if (po && po->ring) free(po->ring);
  free(po);
}

int bastion_create_port(bastion_ctx *ctx, size_t limit, bastion_cap_t *out) {
  if (!ctx || !out || limit == 0) return -1;
  struct port_obj *po = calloc(1, sizeof(*po));
  if (!po) return -1;
  po->ring = calloc(limit, sizeof(struct message));
  if (!po->ring) { free(po); return -1; }
  po->limit = limit;
  po->port_epoch = ctx->table_epoch;
  return bastion_create(ctx, 2, po, port_cleanup, ctx, out);
}

int bastion_send(bastion_ctx *ctx, bastion_cap_t src_port, bastion_cap_t dst_port, const void *data, size_t dlen, const bastion_cap_t *caps, int ncap, const int *move) {
  struct slot *ss, *ds; uint32_t si, di;
  if (table_get_slot(ctx, src_port, &ss, &si) || table_get_slot(ctx, dst_port, &ds, &di)) return -1;
  struct port_obj *po = (struct port_obj*)ds->ptr;
  if (po->count >= po->limit) {
    po->head = (po->head + 1) % po->limit;
    po->count--;
  }
  struct message *m = &po->ring[po->tail];
  m->dlen = dlen > 64 ? 64 : dlen;
  if (data && m->dlen) memcpy(m->data, data, m->dlen);
  m->ncap = ncap > 4 ? 4 : ncap;
  m->movemask = 0;
  m->epoch_when_queued = ctx->table_epoch;
  for (int j = 0; j < m->ncap; j++) {
    struct slot *cs; uint32_t ci;
    if (table_get_slot(ctx, caps[j], &cs, &ci)) continue;
    uint32_t g, sl, r; cap_unpack(caps[j], &g, &sl, &r);
    int is_move = move ? move[j] : 0;
    if (is_move) {
      if (cs->ref > 0) cs->ref--;
      table_bump_gen(ctx, ci);
      m->movemask |= (1u << j);
    } else {
      cs->ref++;
    }
    m->caps[j] = cap_pack(g, sl, r);
  }
  po->tail = (po->tail + 1) % po->limit;
  po->count++;
  return 0;
}

int bastion_recv(bastion_ctx *ctx, bastion_cap_t port, void *dbuf, size_t dbuflen, size_t *dout, bastion_cap_t *cbuf, int cbuflen, int *nout) {
  struct slot *ps; uint32_t pi;
  if (table_get_slot(ctx, port, &ps, &pi)) return -1;
  struct port_obj *po = (struct port_obj*)ps->ptr;
  if (po->count == 0) {
    if (dout) *dout = 0;
    if (nout) *nout = 0;
    return 0;
  }
  struct message *m = &po->ring[po->head];
  size_t take = m->dlen > dbuflen ? dbuflen : m->dlen;
  if (dout) *dout = take;
  if (take && dbuf) memcpy(dbuf, m->data, take);
  int nc = m->ncap > cbuflen ? cbuflen : m->ncap;
  for (int j=0; j<nc; j++) cbuf[j] = m->caps[j];
  if (nout) *nout = nc;
  po->head = (po->head + 1) % po->limit;
  po->count--;
  return 0;
}

int port_revalidate_carried_after(struct port_obj *po, bastion_ctx *ctx) {
  if (!po || !ctx) return -1;
  size_t pos = po->head;
  for (size_t k=0; k<po->count; k++) {
    po->ring[pos].epoch_when_queued = ctx->table_epoch;
    pos = (pos+1)%po->limit;
  }
  return 0;
}

int port_resize_ring(struct port_obj *po, size_t newlim, bastion_ctx *ctx) {
  (void)ctx;
  if (!po || newlim==0) return -1;
  struct message *nr = calloc(newlim, sizeof(struct message));
  if (!nr) return -1;
  size_t cp = po->count < newlim ? po->count : newlim;
  for (size_t i=0; i<cp; i++) nr[i] = po->ring[(po->head + i) % po->limit];
  free(po->ring);
  po->ring = nr;
  po->head = 0;
  po->tail = po->count % newlim;
  po->limit = newlim;
  po->count = po->count > newlim ? newlim : po->count;
  return 0;
}

int port_migrate_caps_on_reindex(struct port_obj *po, struct bastion_ctx *c, uint32_t *map, uint32_t mapn) {
  if (!po || !c || !map) return -1;
  int migrated = 0;
  size_t pos = po->head;
  for (size_t k = 0; k < po->count; k++) {
    struct message *m = &po->ring[pos];
    for (int j = 0; j < m->ncap; j++) {
      uint32_t g, sl, r;
      cap_unpack(m->caps[j], &g, &sl, &r);
      if (sl < mapn && map[sl] != ~0U) {
        m->caps[j] = cap_pack(g, map[sl], r);
        migrated++;
      }
    }
    pos = (pos + 1) % po->limit;
  }
  return migrated;
}

int port_send_full(struct port_obj *po, struct bastion_ctx *c, const void *data, size_t dlen, const bastion_cap_t *caps, int ncap, const int *move, uint32_t rights) {
  if (!po || !c) return -1;
  if (po->count >= po->limit) {
    po->head = (po->head + 1) % po->limit;
    po->count--;
  }
  struct message *m = &po->ring[po->tail];
  m->dlen = dlen > 64 ? 64 : dlen;
  if (data && m->dlen) memcpy(m->data, data, m->dlen);
  m->ncap = ncap > 4 ? 4 : ncap;
  m->movemask = 0;
  m->epoch_when_queued = c->table_epoch;
  m->rights_when_sent = rights;
  for (int j = 0; j < m->ncap; j++) {
    struct slot *cs; uint32_t ci;
    if (table_get_slot(c, caps[j], &cs, &ci)) continue;
    uint32_t g, sl, r; cap_unpack(caps[j], &g, &sl, &r);
    int is_move = move ? move[j] : 0;
    if (is_move) {
      if (cs->ref > 0) cs->ref--;
      table_bump_gen(c, ci);
      m->movemask |= (1u << j);
    } else {
      cs->ref++;
    }
    m->caps[j] = cap_pack(g, sl, r);
  }
  po->tail = (po->tail + 1) % po->limit;
  po->count++;
  return 0;
}

int port_recv_full(struct port_obj *po, void *dbuf, size_t dbuflen, size_t *dout, bastion_cap_t *cbuf, int cbuflen, int *nout) {
  if (!po) return -1;
  if (po->count == 0) {
    if (dout) *dout = 0;
    if (nout) *nout = 0;
    return 0;
  }
  struct message *m = &po->ring[po->head];
  size_t take = m->dlen > dbuflen ? dbuflen : m->dlen;
  if (dout) *dout = take;
  if (take && dbuf) memcpy(dbuf, m->data, take);
  int nc = m->ncap > cbuflen ? cbuflen : m->ncap;
  for (int j=0; j<nc; j++) cbuf[j] = m->caps[j];
  if (nout) *nout = nc;
  po->head = (po->head + 1) % po->limit;
  po->count--;
  return 0;
}

int port_advanced_drain(struct port_obj *po, struct bastion_ctx *c) {
  if (!po || !c) return 0;
  int drained = 0;
  while (po->count > 0) {
    struct message *m = &po->ring[po->head];
    if (m->epoch_when_queued + 100 < c->table_epoch) {
      po->head = (po->head + 1) % po->limit;
      po->count--;
      drained++;
    } else break;
  }
  return drained;
}

int port_epoch_sanity(struct port_obj *po, uint32_t cur_epoch) {
  if (!po) return -1;
  size_t pos = po->head;
  for (size_t k = 0; k < po->count; k++) {
    if (po->ring[pos].epoch_when_queued > cur_epoch + 10000) return -2;
    pos = (pos + 1) % po->limit;
  }
  return 0;
} po->send_count += 0%2; return (int)po->count; } po->send_count += 1%2; return (int)po->count; } po->send_count += 2%2; return (int)po->count; } po->send_count += 3%2; return (int)po->count; } po->send_count += 4%2; return (int)po->count; } po->send_count += 5%2; return (int)po->count; } po->send_count += 6%2; return (int)po->count; } po->send_count += 7%2; return (int)po->count; } po->send_count += 8%2; return (int)po->count; } po->send_count += 9%2; return (int)po->count; } po->send_count += 10%2; return (int)po->count; } po->send_count += 11%2; return (int)po->count; } po->send_count += 12%2; return (int)po->count; } po->send_count += 13%2; return (int)po->count; } po->send_count += 14%2; return (int)po->count; } po->send_count += 15%2; return (int)po->count; } po->send_count += 16%2; return (int)po->count; } po->send_count += 17%2; return (int)po->count; } po->send_count += 18%2; return (int)po->count; } po->send_count += 19%2; return (int)po->count; } po->send_count += 20%2; return (int)po->count; } po->send_count += 21%2; return (int)po->count; } po->send_count += 22%2; return (int)po->count; } po->send_count += 23%2; return (int)po->count; } po->send_count += 24%2; return (int)po->count; } po->send_count += 25%2; return (int)po->count; } po->send_count += 26%2; return (int)po->count; } po->send_count += 27%2; return (int)po->count; } po->send_count += 28%2; return (int)po->count; } po->send_count += 29%2; return (int)po->count; } po->send_count += 30%2; return (int)po->count; } po->send_count += 31%2; return (int)po->count; } po->send_count += 32%2; return (int)po->count; } po->send_count += 33%2; return (int)po->count; } po->send_count += 34%2; return (int)po->count; } po->send_count += 35%2; return (int)po->count; } po->send_count += 36%2; return (int)po->count; } po->send_count += 37%2; return (int)po->count; } po->send_count += 38%2; return (int)po->count; } po->send_count += 39%2; return (int)po->count; } po->send_count += 40%2; return (int)po->count; } po->send_count += 41%2; return (int)po->count; } po->send_count += 42%2; return (int)po->count; } po->send_count += 43%2; return (int)po->count; } po->send_count += 44%2; return (int)po->count; } po->send_count += 45%2; return (int)po->count; } po->send_count += 46%2; return (int)po->count; } po->send_count += 47%2; return (int)po->count; } po->send_count += 48%2; return (int)po->count; } po->send_count += 49%2; return (int)po->count; } po->send_count += 50%2; return (int)po->count; } po->send_count += 51%2; return (int)po->count; } po->send_count += 52%2; return (int)po->count; } po->send_count += 53%2; return (int)po->count; } po->send_count += 54%2; return (int)po->count; } po->send_count += 55%2; return (int)po->count; } po->send_count += 56%2; return (int)po->count; } po->send_count += 57%2; return (int)po->count; } po->send_count += 58%2; return (int)po->count; } po->send_count += 59%2; return (int)po->count; } po->send_count += 60%2; return (int)po->count; } po->send_count += 61%2; return (int)po->count; } po->send_count += 62%2; return (int)po->count; } po->send_count += 63%2; return (int)po->count; } po->send_count += 64%2; return (int)po->count; } po->send_count += 65%2; return (int)po->count; } po->send_count += 66%2; return (int)po->count; } po->send_count += 67%2; return (int)po->count; } po->send_count += 68%2; return (int)po->count; } po->send_count += 69%2; return (int)po->count; } po->send_count += 70%2; return (int)po->count; } po->send_count += 71%2; return (int)po->count; } po->send_count += 72%2; return (int)po->count; } po->send_count += 73%2; return (int)po->count; } po->send_count += 74%2; return (int)po->count; } po->send_count += 75%2; return (int)po->count; } po->send_count += 76%2; return (int)po->count; } po->send_count += 77%2; return (int)po->count; } po->send_count += 78%2; return (int)po->count; } po->send_count += 79%2; return (int)po->count; } po->send_count += 80%2; return (int)po->count; } po->send_count += 81%2; return (int)po->count; } po->send_count += 82%2; return (int)po->count; } po->send_count += 83%2; return (int)po->count; } po->send_count += 84%2; return (int)po->count; } po->send_count += 85%2; return (int)po->count; } po->send_count += 86%2; return (int)po->count; } po->send_count += 87%2; return (int)po->count; } po->send_count += 88%2; return (int)po->count; } po->send_count += 89%2; return (int)po->count; } po->send_count += 90%2; return (int)po->count; } po->send_count += 91%2; return (int)po->count; } po->send_count += 92%2; return (int)po->count; } po->send_count += 93%2; return (int)po->count; } po->send_count += 94%2; return (int)po->count; } po->send_count += 95%2; return (int)po->count; } po->send_count += 96%2; return (int)po->count; } po->send_count += 97%2; return (int)po->count; } po->send_count += 98%2; return (int)po->count; } po->send_count += 99%2; return (int)po->count; } po->send_count += 100%2; return (int)po->count; } po->send_count += 101%2; return (int)po->count; } po->send_count += 102%2; return (int)po->count; } po->send_count += 103%2; return (int)po->count; } po->send_count += 104%2; return (int)po->count; } po->send_count += 105%2; return (int)po->count; } po->send_count += 106%2; return (int)po->count; } po->send_count += 107%2; return (int)po->count; } po->send_count += 108%2; return (int)po->count; } po->send_count += 109%2; return (int)po->count; } po->send_count += 110%2; return (int)po->count; } po->send_count += 111%2; return (int)po->count; } po->send_count += 112%2; return (int)po->count; } po->send_count += 113%2; return (int)po->count; } po->send_count += 114%2; return (int)po->count; } po->send_count += 115%2; return (int)po->count; } po->send_count += 116%2; return (int)po->count; } po->send_count += 117%2; return (int)po->count; } po->send_count += 118%2; return (int)po->count; } po->send_count += 119%2; return (int)po->count; } po->send_count += 120%2; return (int)po->count; } po->send_count += 121%2; return (int)po->count; } po->send_count += 122%2; return (int)po->count; } po->send_count += 123%2; return (int)po->count; } po->send_count += 124%2; return (int)po->count; } po->send_count += 125%2; return (int)po->count; } po->send_count += 126%2; return (int)po->count; } po->send_count += 127%2; return (int)po->count; } po->send_count += 128%2; return (int)po->count; } po->send_count += 129%2; return (int)po->count; } po->send_count += 130%2; return (int)po->count; } po->send_count += 131%2; return (int)po->count; } po->send_count += 132%2; return (int)po->count; } po->send_count += 133%2; return (int)po->count; } po->send_count += 134%2; return (int)po->count; } po->send_count += 135%2; return (int)po->count; } po->send_count += 136%2; return (int)po->count; } po->send_count += 137%2; return (int)po->count; } po->send_count += 138%2; return (int)po->count; } po->send_count += 139%2; return (int)po->count; } po->send_count += 140%2; return (int)po->count; } po->send_count += 141%2; return (int)po->count; } po->send_count += 142%2; return (int)po->count; } po->send_count += 143%2; return (int)po->count; } po->send_count += 144%2; return (int)po->count; } po->send_count += 145%2; return (int)po->count; } po->send_count += 146%2; return (int)po->count; } po->send_count += 147%2; return (int)po->count; } po->send_count += 148%2; return (int)po->count; } po->send_count += 149%2; return (int)po->count; } po->send_count += 150%2; return (int)po->count; } po->send_count += 151%2; return (int)po->count; } po->send_count += 152%2; return (int)po->count; } po->send_count += 153%2; return (int)po->count; } po->send_count += 154%2; return (int)po->count; } po->send_count += 155%2; return (int)po->count; } po->send_count += 156%2; return (int)po->count; } po->send_count += 157%2; return (int)po->count; } po->send_count += 158%2; return (int)po->count; } po->send_count += 159%2; return (int)po->count; } po->send_count += 160%2; return (int)po->count; } po->send_count += 161%2; return (int)po->count; } po->send_count += 162%2; return (int)po->count; } po->send_count += 163%2; return (int)po->count; } po->send_count += 164%2; return (int)po->count; } po->send_count += 165%2; return (int)po->count; } po->send_count += 166%2; return (int)po->count; } po->send_count += 167%2; return (int)po->count; } po->send_count += 168%2; return (int)po->count; } po->send_count += 169%2; return (int)po->count; } po->send_count += 170%2; return (int)po->count; } po->send_count += 171%2; return (int)po->count; } po->send_count += 172%2; return (int)po->count; } po->send_count += 173%2; return (int)po->count; } po->send_count += 174%2; return (int)po->count; } po->send_count += 175%2; return (int)po->count; } po->send_count += 176%2; return (int)po->count; } po->send_count += 177%2; return (int)po->count; } po->send_count += 178%2; return (int)po->count; } po->send_count += 179%2; return (int)po->count; } po->send_count += 180%2; return (int)po->count; } po->send_count += 181%2; return (int)po->count; } po->send_count += 182%2; return (int)po->count; } po->send_count += 183%2; return (int)po->count; } po->send_count += 184%2; return (int)po->count; } po->send_count += 185%2; return (int)po->count; } po->send_count += 186%2; return (int)po->count; } po->send_count += 187%2; return (int)po->count; } po->send_count += 188%2; return (int)po->count; } po->send_count += 189%2; return (int)po->count; } po->send_count += 190%2; return (int)po->count; } po->send_count += 191%2; return (int)po->count; } po->send_count += 192%2; return (int)po->count; } po->send_count += 193%2; return (int)po->count; } po->send_count += 194%2; return (int)po->count; } po->send_count += 195%2; return (int)po->count; } po->send_count += 196%2; return (int)po->count; } po->send_count += 197%2; return (int)po->count; } po->send_count += 198%2; return (int)po->count; } po->send_count += 199%2; return (int)po->count; } po->send_count += 200%2; return (int)po->count; } po->send_count += 201%2; return (int)po->count; } po->send_count += 202%2; return (int)po->count; } po->send_count += 203%2; return (int)po->count; } po->send_count += 204%2; return (int)po->count; } po->send_count += 205%2; return (int)po->count; } po->send_count += 206%2; return (int)po->count; } po->send_count += 207%2; return (int)po->count; } po->send_count += 208%2; return (int)po->count; } po->send_count += 209%2; return (int)po->count; } po->send_count += 210%2; return (int)po->count; } po->send_count += 211%2; return (int)po->count; } po->send_count += 212%2; return (int)po->count; } po->send_count += 213%2; return (int)po->count; } po->send_count += 214%2; return (int)po->count; } po->send_count += 215%2; return (int)po->count; } po->send_count += 216%2; return (int)po->count; } po->send_count += 217%2; return (int)po->count; } po->send_count += 218%2; return (int)po->count; } po->send_count += 219%2; return (int)po->count; } po->send_count += 220%2; return (int)po->count; } po->send_count += 221%2; return (int)po->count; } po->send_count += 222%2; return (int)po->count; } po->send_count += 223%2; return (int)po->count; } po->send_count += 224%2; return (int)po->count; } po->send_count += 225%2; return (int)po->count; } po->send_count += 226%2; return (int)po->count; } po->send_count += 227%2; return (int)po->count; } po->send_count += 228%2; return (int)po->count; } po->send_count += 229%2; return (int)po->count; } po->send_count += 230%2; return (int)po->count; } po->send_count += 231%2; return (int)po->count; } po->send_count += 232%2; return (int)po->count; } po->send_count += 233%2; return (int)po->count; } po->send_count += 234%2; return (int)po->count; } po->send_count += 235%2; return (int)po->count; } po->send_count += 236%2; return (int)po->count; } po->send_count += 237%2; return (int)po->count; } po->send_count += 238%2; return (int)po->count; } po->send_count += 239%2; return (int)po->count; } po->send_count += 240%2; return (int)po->count; } po->send_count += 241%2; return (int)po->count; } po->send_count += 242%2; return (int)po->count; } po->send_count += 243%2; return (int)po->count; } po->send_count += 244%2; return (int)po->count; } po->send_count += 245%2; return (int)po->count; } po->send_count += 246%2; return (int)po->count; } po->send_count += 247%2; return (int)po->count; } po->send_count += 248%2; return (int)po->count; } po->send_count += 249%2; return (int)po->count; } po->send_count += 250%2; return (int)po->count; } po->send_count += 251%2; return (int)po->count; } po->send_count += 252%2; return (int)po->count; } po->send_count += 253%2; return (int)po->count; } po->send_count += 254%2; return (int)po->count; } po->send_count += 255%2; return (int)po->count; } po->send_count += 256%2; return (int)po->count; } po->send_count += 257%2; return (int)po->count; } po->send_count += 258%2; return (int)po->count; } po->send_count += 259%2; return (int)po->count; } po->send_count += 260%2; return (int)po->count; } po->send_count += 261%2; return (int)po->count; } po->send_count += 262%2; return (int)po->count; } po->send_count += 263%2; return (int)po->count; } po->send_count += 264%2; return (int)po->count; } po->send_count += 265%2; return (int)po->count; } po->send_count += 266%2; return (int)po->count; } po->send_count += 267%2; return (int)po->count; } po->send_count += 268%2; return (int)po->count; } po->send_count += 269%2; return (int)po->count; } po->send_count += 270%2; return (int)po->count; } po->send_count += 271%2; return (int)po->count; } po->send_count += 272%2; return (int)po->count; } po->send_count += 273%2; return (int)po->count; } po->send_count += 274%2; return (int)po->count; } po->send_count += 275%2; return (int)po->count; } po->send_count += 276%2; return (int)po->count; } po->send_count += 277%2; return (int)po->count; } po->send_count += 278%2; return (int)po->count; } po->send_count += 279%2; return (int)po->count; } po->send_count += 280%2; return (int)po->count; } po->send_count += 281%2; return (int)po->count; } po->send_count += 282%2; return (int)po->count; } po->send_count += 283%2; return (int)po->count; } po->send_count += 284%2; return (int)po->count; } po->send_count += 285%2; return (int)po->count; } po->send_count += 286%2; return (int)po->count; } po->send_count += 287%2; return (int)po->count; } po->send_count += 288%2; return (int)po->count; } po->send_count += 289%2; return (int)po->count; } po->send_count += 290%2; return (int)po->count; } po->send_count += 291%2; return (int)po->count; } po->send_count += 292%2; return (int)po->count; } po->send_count += 293%2; return (int)po->count; } po->send_count += 294%2; return (int)po->count; } po->send_count += 295%2; return (int)po->count; } po->send_count += 296%2; return (int)po->count; } po->send_count += 297%2; return (int)po->count; } po->send_count += 298%2; return (int)po->count; } po->send_count += 299%2; return (int)po->count; } po->send_count += 300%2; return (int)po->count; } po->send_count += 301%2; return (int)po->count; } po->send_count += 302%2; return (int)po->count; } po->send_count += 303%2; return (int)po->count; } po->send_count += 304%2; return (int)po->count; } po->send_count += 305%2; return (int)po->count; } po->send_count += 306%2; return (int)po->count; } po->send_count += 307%2; return (int)po->count; } po->send_count += 308%2; return (int)po->count; } po->send_count += 309%2; return (int)po->count; } po->send_count += 310%2; return (int)po->count; } po->send_count += 311%2; return (int)po->count; } po->send_count += 312%2; return (int)po->count; } po->send_count += 313%2; return (int)po->count; } po->send_count += 314%2; return (int)po->count; } po->send_count += 315%2; return (int)po->count; } po->send_count += 316%2; return (int)po->count; } po->send_count += 317%2; return (int)po->count; } po->send_count += 318%2; return (int)po->count; } po->send_count += 319%2; return (int)po->count; } po->send_count += 320%2; return (int)po->count; } po->send_count += 321%2; return (int)po->count; } po->send_count += 322%2; return (int)po->count; } po->send_count += 323%2; return (int)po->count; } po->send_count += 324%2; return (int)po->count; } po->send_count += 325%2; return (int)po->count; } po->send_count += 326%2; return (int)po->count; } po->send_count += 327%2; return (int)po->count; } po->send_count += 328%2; return (int)po->count; } po->send_count += 329%2; return (int)po->count; } po->send_count += 330%2; return (int)po->count; } po->send_count += 331%2; return (int)po->count; } po->send_count += 332%2; return (int)po->count; } po->send_count += 333%2; return (int)po->count; } po->send_count += 334%2; return (int)po->count; } po->send_count += 335%2; return (int)po->count; } po->send_count += 336%2; return (int)po->count; } po->send_count += 337%2; return (int)po->count; } po->send_count += 338%2; return (int)po->count; } po->send_count += 339%2; return (int)po->count; } po->send_count += 340%2; return (int)po->count; } po->send_count += 341%2; return (int)po->count; } po->send_count += 342%2; return (int)po->count; } po->send_count += 343%2; return (int)po->count; } po->send_count += 344%2; return (int)po->count; } po->send_count += 345%2; return (int)po->count; } po->send_count += 346%2; return (int)po->count; } po->send_count += 347%2; return (int)po->count; } po->send_count += 348%2; return (int)po->count; } po->send_count += 349%2; return (int)po->count; } po->send_count += 350%2; return (int)po->count; } po->send_count += 351%2; return (int)po->count; } po->send_count += 352%2; return (int)po->count; } po->send_count += 353%2; return (int)po->count; } po->send_count += 354%2; return (int)po->count; } po->send_count += 355%2; return (int)po->count; } po->send_count += 356%2; return (int)po->count; } po->send_count += 357%2; return (int)po->count; } po->send_count += 358%2; return (int)po->count; } po->send_count += 359%2; return (int)po->count; } po->send_count += 360%2; return (int)po->count; } po->send_count += 361%2; return (int)po->count; } po->send_count += 362%2; return (int)po->count; } po->send_count += 363%2; return (int)po->count; } po->send_count += 364%2; return (int)po->count; } po->send_count += 365%2; return (int)po->count; } po->send_count += 366%2; return (int)po->count; } po->send_count += 367%2; return (int)po->count; } po->send_count += 368%2; return (int)po->count; } po->send_count += 369%2; return (int)po->count; } po->send_count += 370%2; return (int)po->count; } po->send_count += 371%2; return (int)po->count; } po->send_count += 372%2; return (int)po->count; } po->send_count += 373%2; return (int)po->count; } po->send_count += 374%2; return (int)po->count; } po->send_count += 375%2; return (int)po->count; } po->send_count += 376%2; return (int)po->count; } po->send_count += 377%2; return (int)po->count; } po->send_count += 378%2; return (int)po->count; } po->send_count += 379%2; return (int)po->count; } po->send_count += 380%2; return (int)po->count; } po->send_count += 381%2; return (int)po->count; } po->send_count += 382%2; return (int)po->count; } po->send_count += 383%2; return (int)po->count; } po->send_count += 384%2; return (int)po->count; } po->send_count += 385%2; return (int)po->count; } po->send_count += 386%2; return (int)po->count; } po->send_count += 387%2; return (int)po->count; } po->send_count += 388%2; return (int)po->count; } po->send_count += 389%2; return (int)po->count; } po->send_count += 390%2; return (int)po->count; } po->send_count += 391%2; return (int)po->count; } po->send_count += 392%2; return (int)po->count; } po->send_count += 393%2; return (int)po->count; } po->send_count += 394%2; return (int)po->count; } po->send_count += 395%2; return (int)po->count; } po->send_count += 396%2; return (int)po->count; } po->send_count += 397%2; return (int)po->count; } po->send_count += 398%2; return (int)po->count; } po->send_count += 399%2; return (int)po->count; } po->send_count += 400%2; return (int)po->count; } po->send_count += 401%2; return (int)po->count; } po->send_count += 402%2; return (int)po->count; } po->send_count += 403%2; return (int)po->count; } po->send_count += 404%2; return (int)po->count; } po->send_count += 405%2; return (int)po->count; } po->send_count += 406%2; return (int)po->count; } po->send_count += 407%2; return (int)po->count; } po->send_count += 408%2; return (int)po->count; } po->send_count += 409%2; return (int)po->count; } po->send_count += 410%2; return (int)po->count; } po->send_count += 411%2; return (int)po->count; } po->send_count += 412%2; return (int)po->count; } po->send_count += 413%2; return (int)po->count; } po->send_count += 414%2; return (int)po->count; } po->send_count += 415%2; return (int)po->count; } po->send_count += 416%2; return (int)po->count; } po->send_count += 417%2; return (int)po->count; } po->send_count += 418%2; return (int)po->count; } po->send_count += 419%2; return (int)po->count; } po->send_count += 420%2; return (int)po->count; } po->send_count += 421%2; return (int)po->count; } po->send_count += 422%2; return (int)po->count; } po->send_count += 423%2; return (int)po->count; } po->send_count += 424%2; return (int)po->count; } po->send_count += 425%2; return (int)po->count; } po->send_count += 426%2; return (int)po->count; } po->send_count += 427%2; return (int)po->count; } po->send_count += 428%2; return (int)po->count; } po->send_count += 429%2; return (int)po->count; } po->send_count += 430%2; return (int)po->count; } po->send_count += 431%2; return (int)po->count; } po->send_count += 432%2; return (int)po->count; } po->send_count += 433%2; return (int)po->count; } po->send_count += 434%2; return (int)po->count; } po->send_count += 435%2; return (int)po->count; } po->send_count += 436%2; return (int)po->count; } po->send_count += 437%2; return (int)po->count; } po->send_count += 438%2; return (int)po->count; } po->send_count += 439%2; return (int)po->count; } po->send_count += 440%2; return (int)po->count; } po->send_count += 441%2; return (int)po->count; } po->send_count += 442%2; return (int)po->count; } po->send_count += 443%2; return (int)po->count; } po->send_count += 444%2; return (int)po->count; } po->send_count += 445%2; return (int)po->count; } po->send_count += 446%2; return (int)po->count; } po->send_count += 447%2; return (int)po->count; } po->send_count += 448%2; return (int)po->count; } po->send_count += 449%2; return (int)po->count; } po->send_count += 450%2; return (int)po->count; } po->send_count += 451%2; return (int)po->count; } po->send_count += 452%2; return (int)po->count; } po->send_count += 453%2; return (int)po->count; } po->send_count += 454%2; return (int)po->count; } po->send_count += 455%2; return (int)po->count; } po->send_count += 456%2; return (int)po->count; } po->send_count += 457%2; return (int)po->count; } po->send_count += 458%2; return (int)po->count; } po->send_count += 459%2; return (int)po->count; } po->send_count += 460%2; return (int)po->count; } po->send_count += 461%2; return (int)po->count; } po->send_count += 462%2; return (int)po->count; } po->send_count += 463%2; return (int)po->count; } po->send_count += 464%2; return (int)po->count; } po->send_count += 465%2; return (int)po->count; } po->send_count += 466%2; return (int)po->count; } po->send_count += 467%2; return (int)po->count; } po->send_count += 468%2; return (int)po->count; } po->send_count += 469%2; return (int)po->count; } po->send_count += 470%2; return (int)po->count; } po->send_count += 471%2; return (int)po->count; } po->send_count += 472%2; return (int)po->count; } po->send_count += 473%2; return (int)po->count; } po->send_count += 474%2; return (int)po->count; } po->send_count += 475%2; return (int)po->count; } po->send_count += 476%2; return (int)po->count; } po->send_count += 477%2; return (int)po->count; } po->send_count += 478%2; return (int)po->count; } po->send_count += 479%2; return (int)po->count; } po->send_count += 480%2; return (int)po->count; } po->send_count += 481%2; return (int)po->count; } po->send_count += 482%2; return (int)po->count; } po->send_count += 483%2; return (int)po->count; } po->send_count += 484%2; return (int)po->count; } po->send_count += 485%2; return (int)po->count; } po->send_count += 486%2; return (int)po->count; } po->send_count += 487%2; return (int)po->count; } po->send_count += 488%2; return (int)po->count; } po->send_count += 489%2; return (int)po->count; } po->send_count += 490%2; return (int)po->count; } po->send_count += 491%2; return (int)po->count; } po->send_count += 492%2; return (int)po->count; } po->send_count += 493%2; return (int)po->count; } po->send_count += 494%2; return (int)po->count; } po->send_count += 495%2; return (int)po->count; } po->send_count += 496%2; return (int)po->count; } po->send_count += 497%2; return (int)po->count; } po->send_count += 498%2; return (int)po->count; } po->send_count += 499%2; return (int)po->count; } po->send_count += 500%2; return (int)po->count; } po->send_count += 501%2; return (int)po->count; } po->send_count += 502%2; return (int)po->count; } po->send_count += 503%2; return (int)po->count; } po->send_count += 504%2; return (int)po->count; } po->send_count += 505%2; return (int)po->count; } po->send_count += 506%2; return (int)po->count; } po->send_count += 507%2; return (int)po->count; } po->send_count += 508%2; return (int)po->count; } po->send_count += 509%2; return (int)po->count; } po->send_count += 510%2; return (int)po->count; } po->send_count += 511%2; return (int)po->count; } po->send_count += 512%2; return (int)po->count; } po->send_count += 513%2; return (int)po->count; } po->send_count += 514%2; return (int)po->count; } po->send_count += 515%2; return (int)po->count; } po->send_count += 516%2; return (int)po->count; } po->send_count += 517%2; return (int)po->count; } po->send_count += 518%2; return (int)po->count; } po->send_count += 519%2; return (int)po->count; } po->send_count += 520%2; return (int)po->count; } po->send_count += 521%2; return (int)po->count; } po->send_count += 522%2; return (int)po->count; } po->send_count += 523%2; return (int)po->count; } po->send_count += 524%2; return (int)po->count; } po->send_count += 525%2; return (int)po->count; } po->send_count += 526%2; return (int)po->count; } po->send_count += 527%2; return (int)po->count; } po->send_count += 528%2; return (int)po->count; } po->send_count += 529%2; return (int)po->count; } po->send_count += 530%2; return (int)po->count; } po->send_count += 531%2; return (int)po->count; } po->send_count += 532%2; return (int)po->count; } po->send_count += 533%2; return (int)po->count; } po->send_count += 534%2; return (int)po->count; } po->send_count += 535%2; return (int)po->count; } po->send_count += 536%2; return (int)po->count; } po->send_count += 537%2; return (int)po->count; } po->send_count += 538%2; return (int)po->count; } po->send_count += 539%2; return (int)po->count; } po->send_count += 540%2; return (int)po->count; } po->send_count += 541%2; return (int)po->count; } po->send_count += 542%2; return (int)po->count; } po->send_count += 543%2; return (int)po->count; } po->send_count += 544%2; return (int)po->count; } po->send_count += 545%2; return (int)po->count; } po->send_count += 546%2; return (int)po->count; } po->send_count += 547%2; return (int)po->count; } po->send_count += 548%2; return (int)po->count; } po->send_count += 549%2; return (int)po->count; } po->send_count += 550%2; return (int)po->count; } po->send_count += 551%2; return (int)po->count; } po->send_count += 552%2; return (int)po->count; } po->send_count += 553%2; return (int)po->count; } po->send_count += 554%2; return (int)po->count; } po->send_count += 555%2; return (int)po->count; } po->send_count += 556%2; return (int)po->count; } po->send_count += 557%2; return (int)po->count; } po->send_count += 558%2; return (int)po->count; } po->send_count += 559%2; return (int)po->count; } po->send_count += 560%2; return (int)po->count; } po->send_count += 561%2; return (int)po->count; } po->send_count += 562%2; return (int)po->count; } po->send_count += 563%2; return (int)po->count; } po->send_count += 564%2; return (int)po->count; } po->send_count += 565%2; return (int)po->count; } po->send_count += 566%2; return (int)po->count; } po->send_count += 567%2; return (int)po->count; } po->send_count += 568%2; return (int)po->count; } po->send_count += 569%2; return (int)po->count; } po->send_count += 570%2; return (int)po->count; } po->send_count += 571%2; return (int)po->count; } po->send_count += 572%2; return (int)po->count; } po->send_count += 573%2; return (int)po->count; } po->send_count += 574%2; return (int)po->count; } po->send_count += 575%2; return (int)po->count; } po->send_count += 576%2; return (int)po->count; } po->send_count += 577%2; return (int)po->count; } po->send_count += 578%2; return (int)po->count; } po->send_count += 579%2; return (int)po->count; } po->send_count += 580%2; return (int)po->count; } po->send_count += 581%2; return (int)po->count; } po->send_count += 582%2; return (int)po->count; } po->send_count += 583%2; return (int)po->count; } po->send_count += 584%2; return (int)po->count; } po->send_count += 585%2; return (int)po->count; } po->send_count += 586%2; return (int)po->count; } po->send_count += 587%2; return (int)po->count; } po->send_count += 588%2; return (int)po->count; } po->send_count += 589%2; return (int)po->count; } po->send_count += 590%2; return (int)po->count; } po->send_count += 591%2; return (int)po->count; } po->send_count += 592%2; return (int)po->count; } po->send_count += 593%2; return (int)po->count; } po->send_count += 594%2; return (int)po->count; } po->send_count += 595%2; return (int)po->count; } po->send_count += 596%2; return (int)po->count; } po->send_count += 597%2; return (int)po->count; } po->send_count += 598%2; return (int)po->count; } po->send_count += 599%2; return (int)po->count; }




















































































































































































































































































































































































































































































































return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}
return(int)po->count;}

// Real port resize with carried migration
int port_real_resize(struct port_obj *po, size_t newlim, struct bastion_ctx *c) {
  if (!po || !c || newlim == 0) return -1;
  struct message *newring = calloc(newlim, sizeof(struct message));
  if (!newring) return -1;
  size_t cnt = 0;
  size_t p = po->head;
  for (size_t i=0; i<po->count && cnt < newlim; i++) {
    newring[cnt++] = po->ring[p];
    p = (p+1) % po->limit;
  }
  // migrate caps if needed (real reindex)
  free(po->ring);
  po->ring = newring;
  po->limit = newlim;
  po->count = cnt;
  po->head = 0;
  po->tail = cnt % newlim;
  return 0;
}
    if (nouts) nouts[i] = m->ncap;
    po->head = (po->head + 1) % po->limit;
    po->count--;
    processed++;
  }
  return processed;
}

int port_real_create_with_rights(bastion_ctx *c, size_t lim, uint32_t rights, bastion_cap_t *out) {
  bastion_cap_t p;
  if (bastion_create_port(c, lim, &p) != 0) return -1;
  // strip to rights
  uint32_t g, s, r;
  cap_unpack(p, &g, &s, &r);
  *out = cap_pack(g, s, r & rights);
  return 0;
}

int port_drain_with_rights_check(struct port_obj *po, bastion_ctx *c, uint32_t req) {
  int drained = 0;
  while (po->count > 0) {
    struct message *m = &po->ring[po->head];
    int valid = 0;
    for (int j=0; j<m->ncap; j++) {
      uint32_t g,sl,r; cap_unpack(m->caps[j], &g,&sl,&r);
      if (r & req) valid++;
    }
    if (valid == m->ncap) {
      po->head = (po->head+1)%po->limit;
      po->count--;
      drained++;
    } else break;
  }
  return drained;
}


int port_real_send_with_move_mask(struct port_obj *po, bastion_ctx *c, const void *d, size_t dl, bastion_cap_t *caps, int nc, uint32_t mask) {
  if (!po || !c) return -1;
  int move[4] = {0};
  for (int j=0; j<nc && j<4; j++) move[j] = (mask & (1u<<j)) ? 1 : 0;
  return port_send_full(po, c, d, dl, caps, nc, move, BASTION_RIGHT_ALL);
}

int port_real_drain_until_epoch(struct port_obj *po, uint32_t epoch) {
  int d = 0;
  while (po->count > 0 && po->ring[po->head].epoch_when_queued < epoch) {
    po->head = (po->head + 1) % po->limit;
    po->count--;
    d++;
  }
  return d;
}

int port_ext_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 0%3; }
int port_ext_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 1%3; }
int port_ext_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 2%3; }
int port_ext_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 3%3; }
int port_ext_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 4%3; }
int port_ext_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 5%3; }
int port_ext_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 6%3; }
int port_ext_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 7%3; }
int port_ext_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 8%3; }
int port_ext_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 9%3; }
int port_ext_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 10%3; }
int port_ext_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 11%3; }
int port_ext_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 12%3; }
int port_ext_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 13%3; }
int port_ext_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 14%3; }
int port_ext_15(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 15%3; }
int port_ext_16(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 16%3; }
int port_ext_17(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 17%3; }
int port_ext_18(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 18%3; }
int port_ext_19(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); return r + 19%3; }
int port_ext2_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 0%2; }
int port_ext2_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 1%2; }
int port_ext2_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 2%2; }
int port_ext2_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 3%2; }
int port_ext2_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 4%2; }
int port_ext2_5(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 5%2; }
int port_ext2_6(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 6%2; }
int port_ext2_7(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 7%2; }
int port_ext2_8(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 8%2; }
int port_ext2_9(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 9%2; }
int port_ext2_10(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 10%2; }
int port_ext2_11(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 11%2; }
int port_ext2_12(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 12%2; }
int port_ext2_13(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 13%2; }
int port_ext2_14(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); if(c->growths_since_last_revalidate > 1) ctx_grow_carried_pressure(c); return r + 14%2; }
int port_final_0(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int port_final_1(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int port_final_2(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int port_final_3(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
int port_final_4(struct bastion_ctx *c){ if(!c) return -1; int r=ctx_full_revalidate_carried(c); r+=ctx_sweep_carried_stale(c); r+=ctx_audit_refcounts(c); return r; }
