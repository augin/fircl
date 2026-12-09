#include "firc/ifmeta.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* Test seams: the system tables the metadata is read from. */
static const char *g_proc_route = "/proc/net/route";
static const char *g_proc_route6 = "/proc/net/ipv6_route";
static const char *g_sys_net = "/sys/class/net";

void firc_ifmeta_set_tables_for_test(const char *proc_route, const char *proc_route6, const char *sys_net) {
    g_proc_route = proc_route != NULL ? proc_route : "/proc/net/route";
    g_proc_route6 = proc_route6 != NULL ? proc_route6 : "/proc/net/ipv6_route";
    g_sys_net = sys_net != NULL ? sys_net : "/sys/class/net";
}

static const firc_iface_meta_t *find(const firc_iface_metas_t *m, const char *name) {
    for (size_t i = 0; i < m->n; i++) {
        if (strcmp(m->items[i].name, name) == 0) { return &m->items[i]; }
    }
    return NULL;
}

static firc_err_t push(firc_iface_metas_t *m, const char *name, size_t *cap) {
    if (strlen(name) >= sizeof(m->items[0].name)) { return FIRC_OK; } /* not an IFNAMSIZ name; not ours to list */
    if (find(m, name) != NULL) { return FIRC_OK; }
    if (m->n == *cap) {
        size_t new_cap = *cap != 0 ? *cap * 2 : 8;
        firc_iface_meta_t *items = realloc(m->items, new_cap * sizeof(*items));
        if (items == NULL) { return FIRC_ERR_NOMEM; }
        m->items = items;
        *cap = new_cap;
    }
    memset(&m->items[m->n], 0, sizeof(m->items[m->n]));
    snprintf(m->items[m->n].name, sizeof(m->items[m->n].name), "%s", name);
    m->n++;
    return FIRC_OK;
}

/* /sys/class/net/<name>/ifalias, trailing whitespace off; empty when none. */
static void read_alias(const char *name, char *out, size_t cap) {
    out[0] = '\0';
    char path[256];
    if (snprintf(path, sizeof(path), "%s/%s/ifalias", g_sys_net, name) >= (int)sizeof(path)) { return; }
    FILE *f = fopen(path, "re");
    if (f == NULL) { return; }
    if (fgets(out, (int)cap, f) == NULL) { out[0] = '\0'; }
    fclose(f);
    size_t n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ' || out[n - 1] == '\t')) {
        out[--n] = '\0';
    }
}

/* Marks every interface with an IPv4 default route (/proc/net/route). */
static void mark_v4_defaults(firc_iface_metas_t *m) {
    FILE *f = fopen(g_proc_route, "re");
    if (f == NULL) { return; }
    char line[256];
    while (fgets(line, (int)sizeof(line), f) != NULL) {
        char name[IFNAMSIZ] = "";
        unsigned long dest = 1, mask = 1;
        if (sscanf(line, "%15s %lx %*s %*s %*s %*s %*s %lx", name, &dest, &mask) != 3) { continue; }
        if (dest != 0 || mask != 0) { continue; }
        /* The loopback is never a WAN, whatever odd routes a VPN leaves through it. */
        if (strcmp(name, "lo") == 0) { continue; }
        firc_iface_meta_t *it = (firc_iface_meta_t *)(void *)find(m, name);
        if (it != NULL) { it->wan = true; }
    }
    fclose(f);
}

/* The same for IPv6 (/proc/net/ipv6_route: 32-hex destination then its prefix length). */
static void mark_v6_defaults(firc_iface_metas_t *m) {
    FILE *f = fopen(g_proc_route6, "re");
    if (f == NULL) { return; }
    char line[512];
    while (fgets(line, (int)sizeof(line), f) != NULL) {
        char dest[33] = "", name[IFNAMSIZ] = "";
        unsigned prefix = 1;
        if (sscanf(line, "%32s %x %*s %*s %*s %*s %*s %*s %15s", dest, &prefix, name) != 3) { continue; }
        if (prefix != 0) { continue; }
        if (strcmp(name, "lo") == 0) { continue; }
        bool zero = true;
        for (size_t i = 0; i < 32 && zero; i++) { zero = dest[i] == '0'; }
        if (!zero) { continue; }
        firc_iface_meta_t *it = (firc_iface_meta_t *)(void *)find(m, name);
        if (it != NULL) { it->wan = true; }
    }
    fclose(f);
}

firc_err_t firc_iface_metas_get(firc_iface_metas_t *out) {
    if (out == NULL) { return FIRC_ERR_INVAL; }
    memset(out, 0, sizeof(*out));
    struct ifaddrs *ifap;
    if (getifaddrs(&ifap) != 0) { return firc_err_from_errno(errno); }

    size_t cap = 0;
    firc_err_t err = FIRC_OK;
    for (struct ifaddrs *p = ifap; p != NULL && err == FIRC_OK; p = p->ifa_next) {
        err = push(out, p->ifa_name, &cap);
    }
    freeifaddrs(ifap);
    if (err != FIRC_OK) {
        firc_iface_metas_free(out);
        return err;
    }
    for (size_t i = 0; i < out->n; i++) { read_alias(out->items[i].name, out->items[i].alias, sizeof(out->items[i].alias)); }
    mark_v4_defaults(out);
    mark_v6_defaults(out);
    return FIRC_OK;
}

const char *firc_iface_metas_alias(const firc_iface_metas_t *m, const char *name) {
    if (m == NULL || name == NULL) { return NULL; }
    const firc_iface_meta_t *it = find(m, name);
    return it != NULL && it->alias[0] != '\0' ? it->alias : NULL;
}

bool firc_iface_metas_wan(const firc_iface_metas_t *m, const char *name) {
    if (m == NULL || name == NULL) { return false; }
    const firc_iface_meta_t *it = find(m, name);
    return it != NULL && it->wan;
}

bool firc_iface_metas_known(const firc_iface_metas_t *m, const char *name) {
    if (m == NULL || name == NULL) { return false; }
    return find(m, name) != NULL;
}

void firc_iface_metas_free(firc_iface_metas_t *m) {
    if (m == NULL) { return; }
    free(m->items);
    memset(m, 0, sizeof(*m));
}
