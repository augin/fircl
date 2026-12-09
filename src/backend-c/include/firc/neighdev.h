#ifndef FIRC_NEIGHDEV_H
#define FIRC_NEIGHDEV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/devices.h"
#include "firc/err.h"
#include "firc/rtnl.h"

/* The system's device table: every resolved neighbour, grouped by its MAC. One address of a MAC names the
 * whole device, which is what mac: selectors and multi-address devices are matched through. */
typedef struct firc_neighdev firc_neighdev_t;

/* NULL on allocation failure. */
firc_neighdev_t *firc_neighdev_new(void);
void firc_neighdev_free(firc_neighdev_t *d);

/* One refresh round through rtnl (a private handle is fine); *changed (NULL for none) is set when the round
 * moved the table. Safe to call from any thread, the table swaps under a lock. */
firc_err_t firc_neighdev_refresh(firc_neighdev_t *d, firc_rtnl_t *rtnl, bool *changed);

/* A firc_devsel_device_fn over the table. */
size_t firc_neighdev_device(const firc_ip_t *client, firc_ip_t *out, size_t cap, firc_mac_t *mac, void *ud);

/* A firc_devsel_hosts_fn over the table: the addresses of each device with one in net/prefix, covered first. */
firc_err_t firc_neighdev_hosts_in(const firc_ip_t *net, uint8_t prefix, bool deny, firc_devsel_addr_fn cb,
                                  void *cb_ud, void *ud);

/* One call per device (MAC) with all its addresses; false from fn stops the walk. */
typedef bool (*firc_neighdev_visit_fn)(void *ud, const firc_mac_t *mac, const firc_ip_t *addrs, size_t n);
void firc_neighdev_visit(firc_neighdev_t *d, firc_neighdev_visit_fn fn, void *ud);

/* Test seam: replaces the table wholesale (an all-zero mac groups by address) and freezes it -- a later
 * refresh leaves a loaded table alone, so tests stay deterministic. */
firc_err_t firc_neighdev_load(firc_neighdev_t *d, const firc_ip_t *addrs, const firc_mac_t *macs, size_t n);

#endif /* FIRC_NEIGHDEV_H */
