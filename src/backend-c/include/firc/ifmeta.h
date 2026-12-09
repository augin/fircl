#ifndef FIRC_IFMETA_H
#define FIRC_IFMETA_H

#include <stdbool.h>
#include <stddef.h>

#include "firc/err.h"

/* What the system knows about an interface, gathered without any router API:
 * the kernel name, its alias (ip link set ... alias ...) and whether it carries a default route. */
typedef struct firc_iface_meta {
    char name[16];  /* IFNAMSIZ */
    char alias[64]; /* empty when the interface has none */
    bool wan;       /* carries an IPv4 or IPv6 default route */
} firc_iface_meta_t;

typedef struct firc_iface_metas {
    firc_iface_meta_t *items;
    size_t n;
} firc_iface_metas_t;

/* Fills *out (free with firc_iface_metas_free); every system interface with a kernel name, no filtering.
 * FIRC_ERR_IO when the system tables cannot be read, FIRC_ERR_NOMEM. */
firc_err_t firc_iface_metas_get(firc_iface_metas_t *out);

/* Interface alias for name, or NULL; a NULL or empty set is fine. */
const char *firc_iface_metas_alias(const firc_iface_metas_t *m, const char *name);

/* True when name is listed and carries a default route. */
bool firc_iface_metas_wan(const firc_iface_metas_t *m, const char *name);

/* True when name is listed at all. */
bool firc_iface_metas_known(const firc_iface_metas_t *m, const char *name);

/* Frees *m and zeroes it; safe on a zeroed struct. */
void firc_iface_metas_free(firc_iface_metas_t *m);

/* Test seam: the tables firc_iface_metas_get reads; NULL restores the system paths. */
void firc_ifmeta_set_tables_for_test(const char *proc_route, const char *proc_route6, const char *sys_net);

#endif /* FIRC_IFMETA_H */
