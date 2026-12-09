#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "firc/devices.h"

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static uint32_t rng = 2463534242u;
static uint32_t xorshift(void) {
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng;
}

static int lan24; /* the layout: 0 spread, 1 lan24 */

/* The system's device table: one MAC and one to three addresses per device. */
typedef struct {
    firc_mac_t mac;
    firc_ip_t addrs[3];
    size_t n;
} row_t;

static row_t *table;
static size_t table_n;

static int ip_eq(const firc_ip_t *a, const firc_ip_t *b) {
    return a->len == b->len && memcmp(a->b, b->b, sizeof(a->b)) == 0;
}

/* The lookups the DNS path does: the device at client, its other addresses and its MAC. */
static size_t table_lookup(const firc_ip_t *client, firc_ip_t *out, size_t cap, firc_mac_t *mac, void *ud) {
    (void)ud;
    for (size_t i = 0; i < table_n; i++) {
        for (size_t k = 0; k < table[i].n; k++) {
            if (!ip_eq(&table[i].addrs[k], client)) { continue; }
            *mac = table[i].mac;
            size_t n = 0;
            for (size_t j = 0; j < table[i].n && n < cap; j++) {
                if (j != k) { out[n++] = table[i].addrs[j]; }
            }
            return n;
        }
    }
    return 0;
}

/* The table row i: one v4 address, or three (v4 and two v6) in the spread layout. */
static void fill_row(row_t *r, size_t i) {
    memset(r, 0, sizeof(*r));
    r->mac.b[0] = 0x02;
    r->mac.b[4] = (uint8_t)(i >> 8);
    r->mac.b[5] = (uint8_t)i;
    size_t per = lan24 ? 1 : 3;
    r->n = per;
    firc_ip_t *a = r->addrs;
    a[0].len = 4;
    if (lan24) {
        a[0].b[0] = 192;
        a[0].b[1] = 168;
        a[0].b[2] = (uint8_t)(i / 254);
        a[0].b[3] = (uint8_t)(i % 254 + 1);
        return;
    }
    a[0].b[0] = 10;
    a[0].b[1] = (uint8_t)(i / 250);
    a[0].b[3] = (uint8_t)(i % 250 + 1);
    a[1].len = 16;
    a[1].b[0] = 0xfd;
    a[1].b[12] = (uint8_t)(i >> 8);
    a[1].b[13] = (uint8_t)i;
    a[1].b[15] = 1;
    a[2].len = 16;
    a[2].b[0] = 0xfe;
    a[2].b[8] = 0x80;
    a[2].b[12] = (uint8_t)(i >> 8);
    a[2].b[13] = (uint8_t)i;
    a[2].b[15] = 2;
}

static void v4_text(size_t i, char out[32]) {
    if (lan24) {
        snprintf(out, 32, "192.168.%zu.%zu", i / 254, i % 254 + 1);
    } else {
        snprintf(out, 32, "10.%zu.0.%zu", i / 250, i % 250 + 1);
    }
}

int main(int argc, char **argv) {
    size_t n = argc > 1 ? strtoul(argv[1], NULL, 10) : 200;
    size_t iters = argc > 2 ? strtoul(argv[2], NULL, 10) : 2000000;
    lan24 = argc > 3 && strcmp(argv[3], "lan24") == 0;
    if (n == 0 || n > 60000 || (argc > 3 && !lan24 && strcmp(argv[3], "spread") != 0)) { return 2; }

    table = calloc(n, sizeof(*table));
    if (table == NULL) { return 1; }
    table_n = n;
    for (size_t i = 0; i < n; i++) { fill_row(&table[i], i); }

    /* A group that allows two devices out of the table: by MAC and by address. */
    char mac_text[18], addr_text[32], allow_mac[24];
    firc_mac_format(&table[n / 2].mac, mac_text);
    snprintf(allow_mac, sizeof(allow_mac), "mac:%s", mac_text);
    v4_text(n / 3, addr_text);
    const char *allow[] = {allow_mac, addr_text};
    firc_devsel_t *sel = NULL;
    if (firc_devsel_compile(allow, 2, NULL, 0, &sel) != FIRC_OK) { return 1; }

    /* Random order drawn before the clock starts. */
    size_t per = table[0].n, n_addrs = n * per;
    firc_ip_t *addrs = malloc(n_addrs * sizeof(*addrs));
    enum { ORDER = 1 << 16 };
    uint32_t *order = malloc(ORDER * sizeof(*order));
    if (addrs == NULL || order == NULL) { return 1; }
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < per; j++) { addrs[i * per + j] = table[i].addrs[j]; }
    }
    for (size_t i = 0; i < ORDER; i++) { order[i] = xorshift() % (uint32_t)n_addrs; }

    /* Warm-up; `admitted` is a count the compiler cannot drop and a reader can check. */
    size_t admitted = 0;
    for (size_t i = 0; i < n_addrs; i++) {
        admitted += firc_devsel_allows(sel, &addrs[i], table_lookup, NULL);
    }
    double t0 = now();
    size_t hits = 0;
    for (size_t i = 0; i < iters; i++) {
        hits += firc_devsel_allows(sel, &addrs[order[i & (ORDER - 1)]], table_lookup, NULL);
    }
    double t1 = now();

    const char *layout = lan24 ? "lan24" : "spread";
    printf("%-6s n=%-6zu addrs=%-6zu  %7.1f ns/check  (%zu checks, %zu of %zu addresses admitted, %zu hits)\n",
           layout, n, n_addrs, (t1 - t0) * 1e9 / (double)iters, iters, admitted, n_addrs, hits);
    firc_devsel_free(sel);
    free(addrs);
    free(order);
    free(table);
    return 0;
}
