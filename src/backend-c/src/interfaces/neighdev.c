#include "firc/neighdev.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

typedef struct entry {
    firc_ip_t ip;
    firc_mac_t mac;
} entry_t;

struct firc_neighdev {
    pthread_mutex_t mu;
    entry_t *v;
    size_t n, cap;
    bool frozen; /* test seam: a loaded table is not to be replaced by a kernel read */
};

firc_neighdev_t *firc_neighdev_new(void) {
    firc_neighdev_t *d = calloc(1, sizeof(*d));
    if (d == NULL) { return NULL; }
    pthread_mutex_init(&d->mu, NULL);
    return d;
}

void firc_neighdev_free(firc_neighdev_t *d) {
    if (d == NULL) { return; }
    pthread_mutex_destroy(&d->mu);
    free(d->v);
    free(d);
}

static int entry_cmp(const void *a, const void *b) {
    const entry_t *x = a, *y = b;
    if (x->ip.len != y->ip.len) { return x->ip.len < y->ip.len ? -1 : 1; }
    int c = memcmp(x->ip.b, y->ip.b, x->ip.len);
    if (c != 0) { return c; }
    return memcmp(x->mac.b, y->mac.b, sizeof(x->mac.b));
}

typedef struct collect {
    entry_t *v;
    size_t n, cap;
    bool oom;
} collect_t;

static void collect_one(void *ud, int family, const uint8_t *addr, size_t addr_len, const uint8_t *mac,
                        size_t mac_len) {
    collect_t *c = ud;
    if (c->oom) { return; }
    size_t want = family == AF_INET ? 4u : 16u;
    if ((family != AF_INET && family != AF_INET6) || addr_len != want || mac_len != sizeof(c->v[0].mac.b)) {
        return;
    }
    if (c->n == c->cap) {
        size_t cap = c->cap != 0 ? c->cap * 2 : 32;
        entry_t *v = realloc(c->v, cap * sizeof(*v));
        if (v == NULL) {
            c->oom = true;
            return;
        }
        c->v = v;
        c->cap = cap;
    }
    memset(&c->v[c->n], 0, sizeof(c->v[c->n]));
    c->v[c->n].ip.len = (uint8_t)want;
    memcpy(c->v[c->n].ip.b, addr, want);
    memcpy(c->v[c->n].mac.b, mac, sizeof(c->v[c->n].mac.b));
    c->n++;
}

static bool same_mac(const entry_t *a, const entry_t *b) {
    return memcmp(a->mac.b, b->mac.b, sizeof(a->mac.b)) == 0;
}

static bool table_equal(const entry_t *a, size_t na, const entry_t *b, size_t nb) {
    if (na != nb) { return false; }
    return na == 0 || memcmp(a, b, na * sizeof(*a)) == 0;
}

firc_err_t firc_neighdev_refresh(firc_neighdev_t *d, firc_rtnl_t *rtnl, bool *changed) {
    if (changed != NULL) { *changed = false; }
    if (d == NULL || rtnl == NULL) { return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&d->mu);
    bool frozen = d->frozen;
    pthread_mutex_unlock(&d->mu);
    if (frozen) { return FIRC_OK; }
    collect_t c = {0};
    firc_err_t err = firc_rtnl_neigh_dump(rtnl, AF_UNSPEC, collect_one, &c);
    if (err != FIRC_OK || c.oom) {
        free(c.v);
        return err != FIRC_OK ? err : FIRC_ERR_NOMEM;
    }
    if (c.n > 1) { qsort(c.v, c.n, sizeof(*c.v), entry_cmp); }
    pthread_mutex_lock(&d->mu);
    bool moved = !table_equal(d->v, d->n, c.v, c.n);
    free(d->v);
    d->v = c.v;
    d->n = c.n;
    d->cap = c.cap;
    pthread_mutex_unlock(&d->mu);
    if (changed != NULL) { *changed = moved; }
    return FIRC_OK;
}

firc_err_t firc_neighdev_load(firc_neighdev_t *d, const firc_ip_t *addrs, const firc_mac_t *macs, size_t n) {
    if (d == NULL || (n > 0 && (addrs == NULL || macs == NULL))) { return FIRC_ERR_INVAL; }
    entry_t *v = n > 0 ? calloc(n, sizeof(*v)) : NULL;
    if (n > 0 && v == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < n; i++) {
        v[i].ip = addrs[i];
        v[i].mac = macs[i];
    }
    if (n > 1) { qsort(v, n, sizeof(*v), entry_cmp); }
    pthread_mutex_lock(&d->mu);
    free(d->v);
    d->v = v;
    d->n = n;
    d->cap = n;
    d->frozen = true;
    pthread_mutex_unlock(&d->mu);
    return FIRC_OK;
}

/* The first index whose entry is the same device as at; entries sorted, so a linear twin hunt is cheap enough. */
static bool same_device(const entry_t *a, const entry_t *b) {
    /* An all-zero MAC groups nothing: such an address is a device of its own. */
    static const firc_mac_t zero = {{0}};
    if (memcmp(a->mac.b, zero.b, sizeof(zero.b)) == 0 || memcmp(b->mac.b, zero.b, sizeof(zero.b)) == 0) {
        return a == b;
    }
    return same_mac(a, b);
}

size_t firc_neighdev_device(const firc_ip_t *client, firc_ip_t *out, size_t cap, firc_mac_t *mac, void *ud) {
    firc_neighdev_t *d = ud;
    if (d == NULL || client == NULL || client->len == 0) { return 0; }
    pthread_mutex_lock(&d->mu);
    size_t n = 0;
    const entry_t *at = NULL;
    for (size_t i = 0; i < d->n && at == NULL; i++) {
        if (d->v[i].ip.len == client->len && memcmp(d->v[i].ip.b, client->b, client->len) == 0) { at = &d->v[i]; }
    }
    if (at != NULL) {
        static const firc_mac_t zero = {{0}};
        if (memcmp(at->mac.b, zero.b, sizeof(zero.b)) != 0) {
            *mac = at->mac;
            for (size_t i = 0; i < d->n && n < cap; i++) {
                if (!same_device(&d->v[i], at)) { continue; }
                if (d->v[i].ip.len == client->len && memcmp(d->v[i].ip.b, client->b, client->len) == 0) { continue; }
                out[n++] = d->v[i].ip;
            }
        }
    }
    pthread_mutex_unlock(&d->mu);
    return n;
}

typedef struct emit {
    firc_devsel_addr_fn cb;
    void *cb_ud;
    const firc_ip_t *net;
    uint8_t prefix;
    bool deny;
} emit_t;

/* Every address of the device holding entry i, covered ones first so an allow's window names the entry. */
static void emit_device(emit_t *e, const firc_neighdev_t *d, size_t i) {
    size_t said = 0;
    size_t window = e->deny ? (size_t)-1 : FIRC_DEVSEL_MAX_DEVICE_ADDRS;
    for (size_t k = 0; k < d->n && said < window; k++) {
        if (!same_device(&d->v[k], &d->v[i])) { continue; }
        if (!firc_devsel_prefix_covers(e->net, e->prefix, &d->v[k].ip)) { continue; }
        said++;
        e->cb(&d->v[k].ip, e->cb_ud);
    }
    for (size_t k = 0; k < d->n && said < window; k++) {
        if (!same_device(&d->v[k], &d->v[i])) { continue; }
        if (firc_devsel_prefix_covers(e->net, e->prefix, &d->v[k].ip)) { continue; }
        said++;
        e->cb(&d->v[k].ip, e->cb_ud);
    }
}

firc_err_t firc_neighdev_hosts_in(const firc_ip_t *net, uint8_t prefix, bool deny, firc_devsel_addr_fn cb,
                                  void *cb_ud, void *ud) {
    firc_neighdev_t *d = ud;
    if (d == NULL || net == NULL || net->len == 0 || cb == NULL) { return FIRC_ERR_INVAL; }
    emit_t e = {cb, cb_ud, net, prefix, deny};
    pthread_mutex_lock(&d->mu);
    for (size_t i = 0; i < d->n; i++) {
        if (!firc_devsel_prefix_covers(net, prefix, &d->v[i].ip)) { continue; }
        /* One report per device: skip addresses an earlier one already brought in. */
        bool said = false;
        for (size_t k = 0; k < i && !said; k++) {
            if (!firc_devsel_prefix_covers(net, prefix, &d->v[k].ip)) { continue; }
            said = same_device(&d->v[k], &d->v[i]);
        }
        if (said) { continue; }
        emit_device(&e, d, i);
    }
    pthread_mutex_unlock(&d->mu);
    return FIRC_OK;
}

void firc_neighdev_visit(firc_neighdev_t *d, firc_neighdev_visit_fn fn, void *ud) {
    if (d == NULL || fn == NULL) { return; }
    pthread_mutex_lock(&d->mu);
    for (size_t i = 0; i < d->n; i++) {
        bool said = false;
        for (size_t k = 0; k < i && !said; k++) { said = same_device(&d->v[k], &d->v[i]); }
        if (said) { continue; }
        size_t n = 0;
        for (size_t k = i; k < d->n; k++) { if (same_device(&d->v[k], &d->v[i])) { n++; } }
        firc_ip_t *addrs = n != 0 ? calloc(n, sizeof(*addrs)) : NULL;
        if (n != 0 && addrs == NULL) { break; }
        size_t j = 0;
        for (size_t k = i; k < d->n && j < n; k++) {
            if (same_device(&d->v[k], &d->v[i])) { addrs[j++] = d->v[k].ip; }
        }
        bool go = fn(ud, &d->v[i].mac, addrs, n);
        free(addrs);
        if (!go) { break; }
    }
    pthread_mutex_unlock(&d->mu);
}
