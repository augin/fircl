#include "firc/router_id.h"

#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "firc/atomic_write.h"
#include "firc/hash.h"
#include "firc/log.h"
#include "firc/rand.h"

static const char *g_machine_id = "/etc/machine-id";
static const char *g_os_release = "/etc/os-release";
static const char *g_dmi_product = "/sys/devices/virtual/dmi/id/product_name";

void firc_router_id_set_files_for_test(const char *machine_id, const char *os_release, const char *dmi_product) {
    g_machine_id = machine_id != NULL ? machine_id : "/etc/machine-id";
    g_os_release = os_release != NULL ? os_release : "/etc/os-release";
    g_dmi_product = dmi_product != NULL ? dmi_product : "/sys/devices/virtual/dmi/id/product_name";
}

static void hex16(const uint8_t d[8], char out[17])
{
    for (int i = 0; i < 8; i++) {
        snprintf(out + i * 2, 3, "%02x", d[i]);
    }
}

void firc_router_id_from_serial(const char *serial, char out[17])
{
    firc_sha256_ctx_t c;
    firc_sha256_init(&c);
    firc_sha256_update(&c, (const uint8_t *)"firc-hwid", sizeof "firc-hwid");
    firc_sha256_update(&c, (const uint8_t *)serial, strlen(serial));
    uint8_t d[FIRC_SHA256_DIGEST_LEN];
    firc_sha256_final(&c, d);
    hex16(d, out);
}

static bool is_id(const char *s)
{
    return strlen(s) == 16 && strspn(s, "0123456789abcdef") == 16;
}

static void make_parents(const char *path)
{
    char p[512];
    if (snprintf(p, sizeof p, "%s", path) >= (int)sizeof p) {
        return;
    }
    char *slash = strrchr(p, '/');
    if (slash == NULL || slash == p) {
        return;
    }
    *slash = '\0';
    for (char *q = p + 1; *q != '\0'; q++) {
        if (*q == '/') {
            *q = '\0';
            (void)mkdir(p, 0700);
            *q = '/';
        }
    }
    (void)mkdir(p, 0700);
}

static void store(const char *path, const char *hwid)
{
    char line[18];
    snprintf(line, sizeof line, "%.16s\n", hwid);
    make_parents(path);
    firc_err_t err = firc_atomic_write(path, line, 17);
    if (err != FIRC_OK) {
        FIRC_WARN("router id: %.120s not written (%s); the id lasts until the next start", path,
                  firc_err_str(err));
    }
}

/* One line of a small system file, whitespace trimmed; empty when unreadable. */
static void read_line(const char *path, char *out, size_t cap)
{
    out[0] = '\0';
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        return;
    }
    if (fgets(out, (int)cap, f) == NULL) {
        out[0] = '\0';
    }
    fclose(f);
    size_t n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ' || out[n - 1] == '\t')) {
        out[--n] = '\0';
    }
}

/* The value of KEY in an os-release file, quotes off; empty when absent. */
static void os_release_get(const char *path, const char *key, char *out, size_t cap)
{
    out[0] = '\0';
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        return;
    }
    char line[512];
    size_t klen = strlen(key);
    while (fgets(line, (int)sizeof line, f) != NULL) {
        if (strncmp(line, key, klen) != 0 || line[klen] != '=') {
            continue;
        }
        char *v = line + klen + 1;
        size_t n = strcspn(v, "\r\n");
        if (n >= 2 && ((v[0] == '"' && v[n - 1] == '"') || (v[0] == '\'' && v[n - 1] == '\''))) {
            v++;
            n -= 2;
        }
        if (n >= cap) {
            n = cap - 1;
        }
        memcpy(out, v, n);
        out[n] = '\0';
        break;
    }
    fclose(f);
}

/* The stored id wins; else one is derived from the machine id (or made at random) and stored. */
static void settle_hwid(firc_router_id_t *id, const char *path)
{
    char buf[64] = "";
    read_line(path, buf, sizeof buf);
    if (is_id(buf)) {
        memcpy(id->hwid, buf, sizeof id->hwid);
        return;
    }
    bool had_file = buf[0] != '\0';
    char machine[256] = "";
    read_line(g_machine_id, machine, sizeof machine);
    if (machine[0] != '\0') {
        firc_router_id_from_serial(machine, id->hwid);
    } else {
        uint8_t d[8];
        if (firc_random_bytes(d, sizeof d) != FIRC_OK) {
            FIRC_WARN("router id: no random bytes, subscriptions go without X-HWID");
            return;
        }
        hex16(d, id->hwid);
    }
    if (had_file) {
        FIRC_WARN("router id: %.120s holds no id, a new one replaces it", path);
    }
    store(path, id->hwid);
}

void firc_router_id_local(firc_router_id_t *id, const char *path)
{
    memset(id, 0, sizeof *id);
    settle_hwid(id, path);
    os_release_get(g_os_release, "VERSION_ID", id->release, sizeof id->release);
    if (id->release[0] == '\0') {
        os_release_get(g_os_release, "PRETTY_NAME", id->release, sizeof id->release);
    }
    read_line(g_dmi_product, id->model, sizeof id->model);
}
