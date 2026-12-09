#ifndef FIRC_ROUTER_ID_H
#define FIRC_ROUTER_ID_H

#include <stdbool.h>

#include "firc/err.h"

typedef struct {
    char hwid[17];
    char release[64];
    char model[64];
} firc_router_id_t;

/* The first 16 hex digits of sha256("firc-hwid\0" serial). */
void firc_router_id_from_serial(const char *serial, char out[17]);

/* The identity of this machine: the id stored at path wins, else one is derived from /etc/machine-id (or made at
 * random when there is none) and stored (0600, parents 0700). release is the OS version from /etc/os-release,
 * model the machine's DMI product name when the system has one. */
void firc_router_id_local(firc_router_id_t *id, const char *path);

/* Test seam: the system files firc_router_id_local reads; NULL restores the system paths. */
void firc_router_id_set_files_for_test(const char *machine_id, const char *os_release, const char *dmi_product);

#endif
