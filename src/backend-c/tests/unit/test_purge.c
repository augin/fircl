#include "greatest.h"
#include "tmpdirs.h"

#include <errno.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fake_conntrack.h"
#include "fake_iptables.h"
#include "fake_rtnl.h"
#include "fake_setnl.h"
#include "firc/events.h"
#include "firc/mark.h"
#include "firc/netfilter_cleaner.h"
#include "firc/purge.h"

typedef struct {
    firc_fake_ipt_t *fake4, *fake6;
    firc_ipt_t *ipt4, *ipt6;
    fake_rtnl_t *kernel;
    firc_rtnl_t *rtnl;
    bool copied;
    char dir[64];
    char pool[128], tmp[128], sock[128], lock[128], fields[128], fields_tmp[136];
} fx_t;

static void seed_family(firc_fake_ipt_t *f, const char *pool) {
    static const char *stale[] = {"-j", "MASQUERADE"};
    const char *const *stale_rules[1] = {stale};
    size_t stale_lens[1] = {2};
    firc_fake_ipt_set_initial_rules(f, "nat", "FIRC_old", stale_rules, stale_lens, 1);
    static const char *stale_jump[] = {"-j", "FIRC_old"};
    const char *const *pre[1] = {stale_jump};
    size_t pre_lens[1] = {2};
    firc_fake_ipt_set_initial_rules(f, "nat", "PREROUTING", pre, pre_lens, 1);
    const char *tcp[] = {"-d", pool, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"};
    const char *const *barrier[1] = {tcp};
    size_t barrier_lens[1] = {8};
    firc_fake_ipt_set_initial_rules(f, "filter", "FIRC_POOLREJECT", barrier, barrier_lens, 1);
    static const char *jump[] = {"-j", "FIRC_POOLREJECT"};
    static const char *foreign[] = {"-i", "eth0", "-j", "ACCEPT"};
    const char *const *fwd[2] = {jump, foreign};
    size_t fwd_lens[2] = {2, 4};
    firc_fake_ipt_set_initial_rules(f, "filter", "FORWARD", fwd, fwd_lens, 2);
}

static const uint8_t k_pool4[4] = {198, 18, 0, 0};
static const uint8_t k_pool6[16] = {0xfd, 0x37, 0x9a, 0};
static const uint8_t k_other4[4] = {10, 99, 0, 0};

static bool up(fx_t *f) {
    memset(f, 0, sizeof(*f));
    f->fake4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    f->fake6 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6);
    seed_family(f->fake4, "198.18.0.0/15");
    seed_family(f->fake6, "fd37:9a00::/48");
    f->ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(f->fake4), "FIRC_");
    f->ipt6 = firc_ipt_new(firc_fake_ipt_as_xt(f->fake6), "FIRC_");
    firc_netfilter_register_base_chains(f->ipt4, f->ipt6);
    f->kernel = fake_rtnl_start(&f->rtnl);
    if (f->kernel == NULL) { return false; }
    fake_rtnl_add_rule(f->kernel, AF_INET, 0x10000, FIRC_MARK_GROUP_MASK, 100, FIRC_RULE_PRIORITY);
    fake_rtnl_add_rule(f->kernel, AF_INET6, 0x10000, FIRC_MARK_GROUP_MASK, 100, FIRC_RULE_PRIORITY);
    fake_rtnl_add_rule(f->kernel, AF_INET, 0x40010000, 0x40ff0000, 0, 51);
    fake_rtnl_add_route(f->kernel, AF_INET, RT_TABLE_MAIN, RTN_UNREACHABLE, FIRC_RTPROT, k_pool4, 15, 4096);
    fake_rtnl_add_route(f->kernel, AF_INET6, RT_TABLE_MAIN, RTN_UNREACHABLE, FIRC_RTPROT, k_pool6, 48, 4096);
    fake_rtnl_add_route(f->kernel, AF_INET, 1000, RTN_UNREACHABLE, FIRC_RTPROT, k_pool4, 15, 5);
    fake_rtnl_add_route(f->kernel, AF_INET, 1000, RTN_UNICAST, FIRC_RTPROT, k_other4, 0, 10);
    fake_rtnl_add_route(f->kernel, AF_INET, 1000, RTN_BLACKHOLE, FIRC_RTPROT, k_other4, 0, 20);
    fake_rtnl_add_route(f->kernel, AF_INET, 1000, RTN_UNICAST, FIRC_RTPROT, k_other4, 0, 30);
    fake_rtnl_scope_last_route(f->kernel, RT_SCOPE_LINK);
    fake_rtnl_add_route(f->kernel, AF_INET, RT_TABLE_MAIN, RTN_UNREACHABLE, RTPROT_STATIC, k_pool4, 15, 4096);
    fake_rtnl_add_route(f->kernel, AF_INET, RT_TABLE_MAIN, RTN_UNREACHABLE, RTPROT_STATIC, k_other4, 16, 10);
    fake_rtnl_add_route(f->kernel, AF_INET, 100, RTN_UNICAST, RTPROT_BOOT, k_other4, 0, 0);
    fake_rtnl_add_rule(f->kernel, AF_INET, 0x989, 0x989, 989, 90);
    snprintf(f->dir, sizeof(f->dir), "/tmp/firc-purge-XXXXXX");
    if (tmpdirs_make(f->dir) == NULL) { return false; }
    snprintf(f->pool, sizeof(f->pool), "%s/pool.state", f->dir);
    snprintf(f->tmp, sizeof(f->tmp), "%s/pool.state.tmp", f->dir);
    snprintf(f->sock, sizeof(f->sock), "%s/firc.sock", f->dir);
    snprintf(f->lock, sizeof(f->lock), "%s/fircd.lock", f->dir);
    snprintf(f->fields, sizeof(f->fields), "%s/fields.state", f->dir);
    snprintf(f->fields_tmp, sizeof(f->fields_tmp), "%s/fields.state.tmp", f->dir);
    const char *files[6] = {f->pool, f->tmp, f->sock, f->lock, f->fields, f->fields_tmp};
    for (int i = 0; i < 6; i++) {
        FILE *fp = fopen(files[i], "w");
        if (fp == NULL) { return false; }
        fputs("x", fp);
        fclose(fp);
    }
    return true;
}

static void down(fx_t *f) {
    firc_rtnl_close(f->rtnl);
    fake_rtnl_stop(f->kernel);
    firc_ipt_free(f->ipt4);
    firc_ipt_free(f->ipt6);
}

static firc_purge_paths_t paths_of(const fx_t *f) {
    firc_purge_paths_t p = {.pool_file = f->pool, .fields_file = f->fields, .sock = f->sock, .lock = f->lock, .run_dir = f->dir};
    return p;
}

static size_t count_rule(firc_fake_ipt_t *f, const char *table, const char *chain, const char *const *rule,
                         size_t n) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t got = 0, hits = 0;
    if (!firc_fake_ipt_get_rules(f, table, chain, &rules, &got)) { return 0; }
    for (size_t i = 0; i < got; i++) {
        if (rules[i]->n_parts != n) { continue; }
        bool same = true;
        for (size_t k = 0; k < n && same; k++) { same = strcmp(rules[i]->parts[k], rule[k]) == 0; }
        if (same) { hits++; }
    }
    return hits;
}

TEST nothing_of_ours_is_left_and_nothing_of_anyone_elses_is_touched(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, &rep));

    static const char *jump[] = {"-j", "FIRC_POOLREJECT"};
    static const char *foreign[] = {"-i", "eth0", "-j", "ACCEPT"};
    firc_fake_ipt_t *fakes[2] = {f.fake4, f.fake6};
    for (int i = 0; i < 2; i++) {
        ASSERT_FALSEm("the stale chain went", firc_fake_ipt_chain_exists(fakes[i], "nat", "FIRC_old"));
        ASSERT_FALSEm("the barrier went", firc_fake_ipt_chain_exists(fakes[i], "filter", "FIRC_POOLREJECT"));
        ASSERT_EQ_FMTm("and its jump", (size_t)0, count_rule(fakes[i], "filter", "FORWARD", jump, 2), "%zu");
        ASSERT_EQ_FMTm("the foreign FORWARD rule stayed", (size_t)1, count_rule(fakes[i], "filter", "FORWARD", foreign, 4), "%zu");
    }
    ASSERT(rep.iptables_ok);

    ASSERT_EQ_FMT((size_t)2, rep.rules_removed, "%zu");
    ASSERT_EQ_FMT((size_t)6, rep.routes_removed, "%zu");
    ASSERTm("a dump afterwards shows nothing of ours", rep.routes_ok);
    ASSERT_EQ_FMTm("nat and filter hold ours and are written once each; mangle holds nothing of ours", (size_t)2,
                   firc_fake_ipt_writes(f.fake4), "%zu");
    ASSERT_EQ_FMT((size_t)2, firc_fake_ipt_writes(f.fake6), "%zu");
    fake_rtnl_msg_t msgs[16];
    size_t n = fake_rtnl_messages(f.kernel, msgs, 16);
    size_t del_routes = 0, del_rules = 0, group_table = 0, v6 = 0, scoped = 0;
    for (size_t i = 0; i < n; i++) {
        if (msgs[i].type == RTM_DELRULE) { del_rules++; }
        if (msgs[i].type != RTM_DELROUTE) { continue; }
        del_routes++;
        ASSERT_EQ_FMTm("every delete carries our tag (what scopes the kernel's match)", FIRC_RTPROT, msgs[i].protocol, "%d");
        ASSERT_FALSEm("never the operator's 10.99/16", msgs[i].dst_len == 16 && memcmp(msgs[i].dst, k_other4, 4) == 0);
        if (msgs[i].table == 1000) { group_table++; }
        if (msgs[i].scope == RT_SCOPE_LINK) { scoped++; }
        if (msgs[i].family == AF_INET6) {
            v6++;
            ASSERT_EQ(48, msgs[i].dst_len);
            ASSERT_EQ(0, memcmp(msgs[i].dst, k_pool6, 16));
        }
    }
    ASSERT_EQ_FMT((size_t)6, del_routes, "%zu");
    ASSERT_EQ_FMTm("the guard of a stopped group went with the rules", (size_t)3, del_rules, "%zu");
    ASSERT_EQ_FMTm("the group table's four routes too", (size_t)4, group_table, "%zu");
    ASSERT_EQ_FMTm("the link-scoped route was deleted as such", (size_t)1, scoped, "%zu");
    ASSERT_EQ_FMT((size_t)2, fake_rtnl_count(f.kernel, RTM_DELROUTE, RTN_UNICAST), "%zu");
    ASSERT_EQ_FMT((size_t)1, fake_rtnl_count(f.kernel, RTM_DELROUTE, RTN_BLACKHOLE), "%zu");
    ASSERT_EQ_FMT((size_t)3, fake_rtnl_count(f.kernel, RTM_DELROUTE, RTN_UNREACHABLE), "%zu");
    ASSERT_EQ_FMTm("the v6 one too", (size_t)1, v6, "%zu");

    struct stat st;
    ASSERT(stat(f.pool, &st) != 0);
    ASSERTm("a save cut short leaves every name in the .tmp: gone too", stat(f.tmp, &st) != 0);
    ASSERT(stat(f.sock, &st) != 0);
    ASSERT(stat(f.lock, &st) != 0);
    ASSERTm("the run dir is gone", stat(f.dir, &st) != 0);
    ASSERT(rep.run_dir_removed);
    down(&f);
    PASS();
}

TEST the_guard_goes_first_and_leaves_the_raw_tables_empty(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_fake_ipt_t *fakes[2] = {f.fake4, f.fake6};
    firc_ipt_t *ipts[2];
    static const char *unseal[] = {"-j", "NDMMARK", "--set-xmark", "0x4/0x10000004"}, *drop[] = {"-j", "DROP"};
    static const char *to_unseal[] = {"-j", "FIRC_UNSEAL"}, *to_guard[] = {"-j", "FIRC_GUARD"};
    static const struct { const char *table, *chain; const char *const *rule; size_t n; } k[] = {
        {"raw", "FIRC_UNSEAL", unseal, 4}, {"raw", "PREROUTING", to_unseal, 2},
        {"raw_out", "FIRC_GUARD", drop, 2}, {"raw_out", "POSTROUTING", to_guard, 2}};
    for (size_t i = 0; i < 2; i++) {
        firc_fake_xt_add_raw(firc_fake_ipt_xt(fakes[i]));
        for (size_t r = 0; r < 4; r++) {
            ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(fakes[i], k[r].table, k[r].chain, &k[r].rule, &k[r].n, 1));
        }
        firc_xt_t *xt = firc_fake_ipt_as_xt(fakes[i]);
        firc_xt_probe_seal(xt);
        ipts[i] = firc_ipt_new(xt, "FIRC_");
    }
    char *before = firc_fake_xt_write_order(firc_fake_ipt_xt(f.fake4));
    ASSERT_EQ(FIRC_OK, firc_purge(ipts[0], ipts[1], f.rtnl, NULL, NULL, "FIRC_", NULL, NULL, NULL));
    char *after = firc_fake_xt_write_order(firc_fake_ipt_xt(f.fake4));
    ASSERT_EQ(0, strncmp(after + strlen(before), "raw_out\n", 8));
    for (size_t i = 0; i < 2; i++) {
        for (size_t r = 0; r < 4; r += 2) {
            char *text = firc_fake_ipt_print(fakes[i], k[r].table);
            ASSERT(text != NULL && strstr(text, "FIRC_") == NULL);
            free(text);
        }
        firc_ipt_free(ipts[i]);
    }
    free(before);
    free(after);
    down(&f);
    PASS();
}

/* Catches: a purge write that loses a race to the firmware not retried. */
TEST a_raced_iptables_write_is_retried(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_fake_ipt_fail_at_commit(f.fake4, 1, FIRC_ERR_AGAIN);
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, &rep));
    ASSERT(rep.iptables_ok);
    ASSERT_EQ_FMTm("the raced write was tried again", (size_t)2, firc_fake_ipt_writes(f.fake4), "%zu");
    ASSERT_FALSE(firc_fake_ipt_chain_exists(f.fake4, "filter", "FIRC_POOLREJECT"));
    down(&f);
    PASS();
}

/* Catches: a refused route delete hidden, not propagated, or stopping the file removal. */
TEST a_route_the_kernel_will_not_delete_is_reported_not_hidden(void) {
    fx_t f;
    ASSERT(up(&f));
    fake_rtnl_fail_next_of(f.kernel, RTM_DELROUTE, EPERM);
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT(firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, &rep) != FIRC_OK);
    ASSERT(rep.iptables_ok);
    ASSERT_EQ_FMTm("the rules went anyway, untouched by the refusal", (size_t)2, rep.rules_removed, "%zu");
    ASSERT_FALSEm("a route of ours is still there, and the report says so", rep.routes_ok);
    struct stat st;
    ASSERTm("the files went anyway", stat(f.pool, &st) != 0 && stat(f.dir, &st) != 0);
    down(&f);
    PASS();
}

/* Catches: a failed barrier removal skipping the routes or the files. */
TEST every_step_runs_whatever_the_earlier_ones_did(void) {
    fx_t f;
    ASSERT(up(&f));
    for (int i = 0; i < 3; i++) { firc_fake_ipt_fail_next_write(f.fake4, FIRC_ERR_IO); }
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_ERR_IO, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, &rep));
    ASSERT_FALSE(rep.iptables_ok);
    ASSERT_EQ_FMT((size_t)6, rep.routes_removed, "%zu");
    ASSERT_EQ_FMT((size_t)2, rep.rules_removed, "%zu");
    struct stat st;
    ASSERTm("the files went anyway", stat(f.pool, &st) != 0 && stat(f.dir, &st) != 0);
    down(&f);
    PASS();
}

/* Catches: a tolerated ESRCH taken as clean while a dump still shows the route. */
TEST a_route_still_there_after_a_tolerated_delete_is_reported(void) {
    fx_t f;
    ASSERT(up(&f));
    fake_rtnl_fail_next_of(f.kernel, RTM_DELROUTE, ESRCH);
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT_EQ_FMT(FIRC_ERR_STATE, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, &rep), "%d");
    ASSERT_FALSE(rep.routes_ok);
    ASSERT_EQ_FMTm("a delete the kernel found nothing for is not counted", (size_t)5, rep.routes_removed, "%zu");
    down(&f);
    PASS();
}

/* Catches: a refused ip rule delete not failing the purge. */
TEST a_rule_the_kernel_will_not_delete_fails_the_purge(void) {
    fx_t f;
    ASSERT(up(&f));
    fake_rtnl_fail_next_of(f.kernel, RTM_DELRULE, EPERM);
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT(firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, &rep) != FIRC_OK);
    ASSERTm("the routes were still taken", rep.routes_ok);
    down(&f);
    PASS();
}

/* Catches: a file that cannot be removed not failing the purge. */
TEST a_file_that_cannot_be_removed_fails_the_purge(void) {
    if (geteuid() == 0) { SKIPm("permissions do not bind root"); }
    fx_t f;
    ASSERT(up(&f));
    char keep_dir[64] = "/tmp/firc-purge-keep-XXXXXX";
    ASSERT(tmpdirs_make(keep_dir) != NULL);
    char kept[128];
    snprintf(kept, sizeof(kept), "%s/firc.sock", keep_dir);
    FILE *fp = fopen(kept, "w");
    ASSERT(fp != NULL);
    fclose(fp);
    ASSERT_EQ(0, chmod(keep_dir, 0555));
    firc_purge_paths_t p = paths_of(&f);
    p.sock = kept;
    unlink(f.sock);
    firc_purge_report_t rep;
    ASSERT(firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, &rep) != FIRC_OK);
    struct stat st;
    ASSERTm("the run dir itself went", stat(f.dir, &st) != 0);
    chmod(keep_dir, 0700);
    down(&f);
    PASS();
}

/* Catches: missing netlink skipping the chains, or not reported. */
TEST without_netlink_the_chains_still_go(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT(firc_purge(f.ipt4, f.ipt6, NULL, NULL, NULL, "FIRC_", NULL, &p, &rep) != FIRC_OK);
    ASSERT(rep.iptables_ok);
    ASSERT_FALSE(rep.routes_ok);
    ASSERT_FALSE(firc_fake_ipt_chain_exists(f.fake6, "filter", "FIRC_POOLREJECT"));
    down(&f);
    PASS();
}

/* Catches: a refused filter or mangle dump left behind by --purge (the run dir then stays). */
TEST the_refused_table_dumps_go_with_the_purge(void) {
    fx_t f;
    ASSERT(up(&f));
    static const char *const names[] = {"refused-ipv4-filter.bin",  "refused-ipv4-mangle.bin", "refused-ipv4-nat.bin",
                                        "refused-ipv4-raw.bin",     "refused-ipv4-raw_out.bin", "refused-ipv6-filter.bin",
                                        "refused-ipv6-mangle.bin",  "refused-ipv6-nat.bin",    "refused-ipv6-raw.bin",
                                        "refused-ipv6-raw_out.bin"};
    char path[10][160];
    for (int i = 0; i < 10; i++) {
        snprintf(path[i], sizeof(path[i]), "%s/%s", f.dir, names[i]);
        FILE *fp = fopen(path[i], "w");
        ASSERT(fp != NULL);
        fputs("x", fp);
        fclose(fp);
    }
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    (void)firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, &rep);
    struct stat st;
    for (int i = 0; i < 10; i++) {
        ASSERT(stat(path[i], &st) != 0 && errno == ENOENT);
    }
    ASSERT(rep.run_dir_removed);
    down(&f);
    PASS();
}

/* Catches: a purge on a kernel without IPv6 failing or skipping the IPv4 tables because the v6 engine is absent. */
TEST without_an_ipv6_engine_the_ipv4_tables_still_go(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_ipt_free(f.ipt6);
    f.ipt6 = NULL;
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, NULL, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, &rep));
    ASSERT(rep.iptables_ok);
    ASSERT_FALSE(firc_fake_ipt_chain_exists(f.fake4, "nat", "FIRC_old"));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(f.fake4, "filter", "FIRC_POOLREJECT"));
    down(&f);
    PASS();
}

static const uint8_t k_lan4[4] = {192, 168, 1, 10};
static const uint8_t k_lan6[16] = {0xfd, 0x11};
static const uint8_t k_far4[4][4] = {{203, 0, 113, 1}, {203, 0, 113, 2}, {203, 0, 113, 3}, {203, 0, 113, 4}};
static const uint8_t k_far6[16] = {0x20, 0x01, 0x0d, 0xb8, 1};

static fake_ct_t *live_flows(firc_ct_t **ct) {
    fake_ct_t *k = fake_ct_start(ct);
    if (k == NULL) { return NULL; }
    fake_ct_add(k, AF_INET, k_lan4, k_pool4, k_far4[0], FIRC_MARK_HANDLED | firc_mark_group_value(3));
    fake_ct_add(k, AF_INET6, k_lan6, k_pool6, k_far6, FIRC_MARK_HANDLED | firc_mark_group_value(3));
    fake_ct_add(k, AF_INET, k_lan4, k_far4[1], k_far4[1], FIRC_MARK_HANDLED);
    fake_ct_add(k, AF_INET, k_lan4, k_far4[2], k_far4[2], 0);
    fake_ct_add(k, AF_INET, k_lan4, k_far4[3], k_far4[3], FIRC_MARK_HANDLED | 0x0ffffaaau);
    return k;
}

TEST the_flows_of_ours_go_and_the_others_stay(void) {
    const bool release[2] = {false, true};
    for (int i = 0; i < 2; i++) {
        fx_t f;
        ASSERT(up(&f));
        firc_ct_t *ct = NULL;
        fake_ct_t *k = live_flows(&ct);
        ASSERT(k != NULL);
        firc_purge_paths_t p = paths_of(&f);
        firc_purge_report_t rep;
        ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, ct, "FIRC_", NULL, release[i] ? NULL : &p, &rep));
        ASSERT_EQ_FMT((size_t)2, rep.flows, "%zu");
        ASSERT(fake_ct_deleted(k, k_far4[0], 4));
        ASSERT(fake_ct_deleted(k, k_far6, 16));
        ASSERT_EQ_FMT((size_t)3, fake_ct_remaining(k), "%zu");
        firc_ct_close(ct);
        fake_ct_stop(k);
        down(&f);
    }
    PASS();
}

static fake_ct_t *many_flows(firc_ct_t **ct, size_t many) {
    fake_ct_t *k = fake_ct_start(ct);
    for (size_t i = 0; k != NULL && i < many; i++) {
        const uint8_t far[4] = {203, 0, (uint8_t)(i >> 8), (uint8_t)i};
        fake_ct_add(k, AF_INET, k_lan4, far, far, FIRC_MARK_HANDLED | firc_mark_group_value(3));
    }
    return k;
}

TEST more_flows_than_one_pass_holds_all_go(void) {
    fx_t f;
    ASSERT(up(&f));
    const size_t many = 4200;
    firc_ct_t *ct = NULL;
    fake_ct_t *k = many_flows(&ct, many);
    ASSERT(k != NULL);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, ct, "FIRC_", NULL, NULL, &rep));
    ASSERT_EQ_FMT(many, rep.flows, "%zu");
    ASSERT_EQ_FMT((size_t)0, fake_ct_remaining(k), "%zu");
    firc_ct_close(ct);
    fake_ct_stop(k);
    down(&f);
    PASS();
}

TEST with_the_chains_still_there_the_flows_get_one_pass(void) {
    fx_t f;
    ASSERT(up(&f));
    for (int i = 0; i < 3; i++) { firc_fake_ipt_fail_next_write(f.fake4, FIRC_ERR_IO); }
    firc_ct_t *ct = NULL;
    fake_ct_t *k = many_flows(&ct, 4200);
    ASSERT(k != NULL);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_ERR_IO, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, ct, "FIRC_", NULL, NULL, &rep));
    ASSERT(fake_ct_remaining(k) > 0);
    ASSERT_EQ_FMT((size_t)2, fake_ct_dumps(k), "%zu");
    firc_ct_close(ct);
    fake_ct_stop(k);
    down(&f);
    PASS();
}

TEST a_flow_the_kernel_will_not_delete_fails_the_release_and_stops_nothing(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_ct_t *ct = NULL;
    fake_ct_t *k = live_flows(&ct);
    ASSERT(k != NULL);
    fake_ct_fail_next_delete(k, EPERM);
    firc_purge_report_t rep;
    ASSERT_EQ_FMT(firc_err_from_errno(EPERM), firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, ct, "FIRC_", NULL, NULL, &rep), "%d");
    ASSERT_EQ_FMT((size_t)1, rep.flows, "%zu");
    ASSERT_EQ_FMT((size_t)2, rep.rules_removed, "%zu");
    ASSERT_EQ_FMT((size_t)6, rep.routes_removed, "%zu");
    firc_ct_close(ct);
    fake_ct_stop(k);
    down(&f);
    PASS();
}

static void copy_the_pool_route(const fake_rtnl_msg_t *m, void *ud) {
    fx_t *f = ud;
    if (m->type != RTM_DELROUTE || m->table != RT_TABLE_MAIN || m->family != AF_INET || f->copied) { return; }
    f->copied = true;
    fake_rtnl_add_route(f->kernel, AF_INET, 4096, RTN_UNREACHABLE, RTPROT_BOOT, k_pool4, 15, 4096);
}

TEST a_copy_made_during_the_purge_goes_too(void) {
    fx_t f;
    ASSERT(up(&f));
    fake_rtnl_on_record(f.kernel, copy_the_pool_route, &f);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, NULL, &rep));
    ASSERT(f.copied);
    ASSERT_EQ_FMT((size_t)7, rep.routes_removed, "%zu");
    down(&f);
    PASS();
}

TEST a_copy_that_would_not_go_is_found_by_the_next_purge(void) {
    fx_t f;
    ASSERT(up(&f));
    fake_rtnl_add_route(f.kernel, AF_INET, 4096, RTN_UNREACHABLE, RTPROT_BOOT, k_pool4, 15, 4096);
    fake_rtnl_fail_next_of(f.kernel, RTM_DELROUTE, EPERM);
    firc_purge_report_t rep;
    ASSERT(firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, NULL, &rep) != FIRC_OK);
    ASSERT_EQ_FMT((size_t)4, rep.routes_removed, "%zu");
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, NULL, &rep));
    ASSERT_EQ_FMT((size_t)3, rep.routes_removed, "%zu");
    down(&f);
    PASS();
}

static void two_copies(const fx_t *f, uint32_t table) {
    fake_rtnl_add_route(f->kernel, AF_INET, table, RTN_UNREACHABLE, RTPROT_BOOT, k_pool4, 15, 4096);
    fake_rtnl_add_route(f->kernel, AF_INET6, table, RTN_UNREACHABLE, RTPROT_BOOT, k_pool6, 48, 4096);
}

TEST a_copy_written_after_a_release_is_found_by_the_next(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_last_run_t last = {0};
    firc_last_run_add(&last, FIRC_LAST_RUN_PREFIX, "FIRC_");
    firc_last_run_add(&last, FIRC_LAST_RUN_POOL, "198.18.0.0/15");
    firc_last_run_add(&last, FIRC_LAST_RUN_POOL, "no address");
    firc_last_run_add(&last, FIRC_LAST_RUN_POOL, "fd37:9a00::/48");
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", &last, NULL, &rep));
    two_copies(&f, 4096);
    fake_rtnl_add_route(f.kernel, AF_INET, 4096, RTN_UNREACHABLE, RTPROT_BOOT, k_other4, 15, 4096);
    fake_rtnl_add_route(f.kernel, AF_INET, 4096, RTN_UNREACHABLE, RTPROT_BOOT, k_pool4, 15, 7);
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", &last, NULL, &rep));
    ASSERT_EQ_FMT((size_t)2, rep.routes_removed, "%zu");
    down(&f);
    PASS();
}

TEST the_last_run_file_goes_only_with_a_clean_kernel(void) {
    fx_t f;
    ASSERT(up(&f));
    char last[128];
    snprintf(last, sizeof(last), "%s/last-run", f.dir);
    FILE *fp = fopen(last, "w");
    ASSERT(fp != NULL);
    fclose(fp);
    firc_purge_paths_t p = paths_of(&f);
    p.last_run_file = last;
    char traffic[128];
    snprintf(traffic, sizeof(traffic), "%s/traffic", f.dir);
    fp = fopen(traffic, "w");
    ASSERT(fp != NULL);
    fclose(fp);
    p.traffic_file = traffic;
    fake_rtnl_fail_next_of(f.kernel, RTM_DELROUTE, EPERM);
    ASSERT(firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, NULL) != FIRC_OK);
    ASSERT_EQ(0, access(last, F_OK));
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, &p, NULL));
    ASSERT(access(last, F_OK) != 0);
    ASSERT(access(traffic, F_OK) != 0);
    ASSERT(access(f.dir, F_OK) != 0);
    down(&f);
    PASS();
}

TEST a_killed_daemon_s_group_routes_are_counted(void) {
    fx_t f;
    ASSERT(up(&f));
    fake_rtnl_add_rule(f.kernel, AF_INET, 0x20000, FIRC_MARK_GROUP_MASK, 1000, FIRC_RULE_PRIORITY);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, NULL, &rep));
    ASSERT_EQ_FMT((size_t)3, rep.rules_removed, "%zu");
    ASSERT_EQ_FMT((size_t)6, rep.routes_removed, "%zu");
    down(&f);
    PASS();
}

TEST the_firmware_s_copies_of_the_pool_route_go_too(void) {
    fx_t f;
    ASSERT(up(&f));
    fake_rtnl_add_route(f.kernel, AF_INET, 4096, RTN_UNREACHABLE, RTPROT_BOOT, k_pool4, 15, 4096);
    fake_rtnl_scope_last_route(f.kernel, RT_SCOPE_LINK);
    fake_rtnl_add_route(f.kernel, AF_INET6, 4096, RTN_UNREACHABLE, RTPROT_BOOT, k_pool6, 48, 4096);
    fake_rtnl_add_route(f.kernel, AF_INET, 4098, RTN_UNREACHABLE, RTPROT_BOOT, k_pool4, 15, 7);
    fake_rtnl_add_route(f.kernel, AF_INET, 4098, RTN_UNREACHABLE, RTPROT_BOOT, k_pool4, 16, 4096);
    fake_rtnl_add_route(f.kernel, AF_INET, 4098, RTN_UNREACHABLE, RTPROT_BOOT, k_other4, 15, 4096);
    fake_rtnl_add_route(f.kernel, AF_INET, 4100, RTN_UNREACHABLE, RTPROT_STATIC, k_pool4, 15, 4096);
    fake_rtnl_add_route(f.kernel, AF_INET, 4100, RTN_UNICAST, RTPROT_BOOT, k_pool4, 15, 4096);
    fake_rtnl_add_route(f.kernel, AF_INET, RT_TABLE_MAIN, RTN_UNREACHABLE, RTPROT_BOOT, k_pool4, 15, 4096);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, NULL, &rep));
    ASSERT_EQ_FMT((size_t)8, rep.routes_removed, "%zu");
    fake_rtnl_msg_t m[32];
    size_t n = fake_rtnl_messages(f.kernel, m, 32), v4 = 0, v6 = 0;
    for (size_t i = 0; i < n; i++) {
        if (m[i].type != RTM_DELROUTE || m[i].protocol == FIRC_RTPROT) { continue; }
        ASSERT_EQ_FMT(4096u, m[i].table, "%u");
        ASSERT_EQ_FMT((unsigned)RTN_UNREACHABLE, (unsigned)m[i].rtm_type, "%u");
        if (m[i].family == AF_INET) { v4++; } else { v6++; }
    }
    ASSERT_EQ_FMT((size_t)1, v4, "%zu");
    ASSERT_EQ_FMT((size_t)1, v6, "%zu");
    down(&f);
    PASS();
}

typedef struct {
    firc_fake_ipt_t *ipt;
    bool chains;
    int seen;
} order_t;

static void chains_at_flush(void *ud) {
    order_t *o = ud;
    o->seen++;
    o->chains = o->chains || firc_fake_ipt_chain_exists(o->ipt, "nat", "FIRC_old");
}

TEST the_chains_are_gone_before_the_flows(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_ct_t *ct = NULL;
    fake_ct_t *k = live_flows(&ct);
    ASSERT(k != NULL);
    order_t o = {f.fake4, false, 0};
    fake_ct_on_dump(k, chains_at_flush, &o);
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, ct, "FIRC_", NULL, NULL, NULL));
    ASSERT(o.seen > 0);
    ASSERT_FALSE(o.chains);
    firc_ct_close(ct);
    fake_ct_stop(k);
    down(&f);
    PASS();
}

TEST a_release_takes_the_kernel_state_and_leaves_the_files(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, NULL, &rep));
    firc_fake_ipt_t *fakes[2] = {f.fake4, f.fake6};
    for (int i = 0; i < 2; i++) {
        ASSERT_FALSE(firc_fake_ipt_chain_exists(fakes[i], "nat", "FIRC_old"));
        ASSERT_FALSE(firc_fake_ipt_chain_exists(fakes[i], "filter", "FIRC_POOLREJECT"));
    }
    ASSERT_EQ_FMT((size_t)2, rep.rules_removed, "%zu");
    ASSERT_EQ_FMT((size_t)6, rep.routes_removed, "%zu");
    ASSERT_FALSE(rep.run_dir_removed);
    const char *files[6] = {f.pool, f.tmp, f.sock, f.lock, f.fields, f.fields_tmp};
    struct stat st;
    for (int i = 0; i < 6; i++) { ASSERT_EQm(files[i], 0, stat(files[i], &st)); }
    down(&f);
    PASS();
}

static fake_setnl_t *crash_sets(firc_setnl_t **sets) {
    fake_setnl_t *k = fake_setnl_start(sets);
    if (k == NULL) { return NULL; }
    fake_setnl_plant(k, "FIRC_deadbeefS4", 4);
    fake_setnl_plant(k, "FIRC_deadbeefT6", 6);
    fake_setnl_plant(k, "_NDM_X", 4);
    return k;
}

TEST the_sweep_helper_with_an_empty_keep_takes_every_set_of_ours(void) {
    firc_setnl_t *sets = NULL;
    fake_setnl_t *k = crash_sets(&sets);
    ASSERT(k != NULL);
    size_t destroyed = 0;
    ASSERT_EQ(FIRC_OK, firc_purge_sets(sets, "FIRC_", &destroyed));
    ASSERT_EQ_FMT((size_t)2, destroyed, "%zu");
    ASSERT_FALSE(fake_setnl_has(k, "FIRC_deadbeefS4"));
    ASSERT_FALSE(fake_setnl_has(k, "FIRC_deadbeefT6"));
    ASSERT(fake_setnl_has(k, "_NDM_X"));
    firc_setnl_free(sets);
    fake_setnl_stop(k);
    PASS();
}

TEST purge_destroys_the_sets_and_counts_them(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_setnl_t *sets = NULL;
    fake_setnl_t *k = crash_sets(&sets);
    ASSERT(k != NULL);
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, sets, NULL, "FIRC_", NULL, &p, &rep));
    ASSERT_EQ_FMT((size_t)2, rep.sets, "%zu");
    ASSERT_FALSE(fake_setnl_has(k, "FIRC_deadbeefS4"));
    ASSERT_FALSE(fake_setnl_has(k, "FIRC_deadbeefT6"));
    ASSERT(fake_setnl_has(k, "_NDM_X"));
    firc_setnl_free(sets);
    fake_setnl_stop(k);
    down(&f);
    PASS();
}

TEST purge_with_a_busy_set_exits_nonzero(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_setnl_t *sets = NULL;
    fake_setnl_t *k = crash_sets(&sets);
    ASSERT(k != NULL);
    fake_setnl_reference(k, "FIRC_deadbeefS4", true);
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT(firc_purge(f.ipt4, f.ipt6, f.rtnl, sets, NULL, "FIRC_", NULL, &p, &rep) != FIRC_OK);
    ASSERT(rep.iptables_ok);
    ASSERT(fake_setnl_has(k, "FIRC_deadbeefS4"));
    ASSERT_FALSE(fake_setnl_has(k, "FIRC_deadbeefT6"));
    firc_setnl_free(sets);
    fake_setnl_stop(k);
    down(&f);
    PASS();
}

TEST a_kernel_without_ip_set_has_no_sets_to_sweep(void) {
    fx_t f;
    ASSERT(up(&f));
    firc_setnl_t *sets = NULL;
    fake_setnl_t *k = fake_setnl_start(&sets);
    ASSERT(k != NULL);
    fake_setnl_no_subsystem(k);
    size_t destroyed = 7;
    ASSERT_EQ(FIRC_OK, firc_purge_sets(sets, "FIRC_", &destroyed));
    ASSERT_EQ_FMT((size_t)0, destroyed, "%zu");
    firc_purge_paths_t p = paths_of(&f);
    firc_purge_report_t rep;
    ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, sets, NULL, "FIRC_", NULL, &p, &rep));
    firc_setnl_free(sets);
    fake_setnl_stop(k);
    down(&f);
    PASS();
}

/* firc_purge_begin: the instance lock around a purge run. */
static firc_err_t p_lock_ok(const char *path, int *fd) {
    (void)path;
    *fd = -1;
    return FIRC_OK;
}

static firc_err_t p_lock_busy(const char *path, int *fd) {
    (void)path;
    *fd = -1;
    return FIRC_ERR_EXIST;
}

static firc_err_t p_lock_failed(const char *path, int *fd) {
    (void)path;
    *fd = -1;
    return FIRC_ERR_IO;
}

TEST a_purge_beside_a_running_daemon_touches_nothing(void) {
    /* catches: a purge beside a live daemon that goes on to delete what that daemon owns */
    const firc_purge_lock_t lock = {p_lock_busy, "/run/x.lock"};
    int fd = 5;
    ASSERT_EQ(1, firc_purge_begin(&lock, &fd));
    ASSERT_EQ(-1, fd);
    PASS();
}

TEST a_purge_takes_the_lock_it_runs_under(void) {
    const firc_purge_lock_t lock = {p_lock_ok, "/run/x.lock"};
    int fd = -2;
    ASSERT_EQ(0, firc_purge_begin(&lock, &fd));
    PASS();
}

TEST a_lock_error_that_is_not_a_refusal_still_purges(void) {
    const firc_purge_lock_t lock = {p_lock_failed, "/run/x.lock"};
    int fd = 5;
    ASSERT_EQ(0, firc_purge_begin(&lock, &fd));
    ASSERT_EQ(-1, fd);
    PASS();
}

TEST the_input_accept_chain_and_its_jump_are_removed_and_a_foreign_input_rule_stays(void) {
    for (int release = 0; release < 2; release++) {
        fx_t f;
        ASSERT(up(&f));
        static const char *accept[] = {"-p", "tcp", "-m", "mark", "--mark", "0x40000000/0x40000000", "-m",
                                       "conntrack", "--ctstate", "DNAT", "-m", "tcp", "--dport", "3600:3699", "-j", "ACCEPT"};
        const char *const *redirin[1] = {accept};
        size_t redirin_lens[1] = {16};
        firc_fake_ipt_set_initial_rules(f.fake6, "filter", "FIRC_REDIRIN", redirin, redirin_lens, 1);
        static const char *foreign[] = {"-i", "eth0", "-j", "ACCEPT"};
        static const char *jump[] = {"-j", "FIRC_REDIRIN"};
        const char *const *input[2] = {foreign, jump};
        size_t input_lens[2] = {4, 2};
        firc_fake_ipt_set_initial_rules(f.fake6, "filter", "INPUT", input, input_lens, 2);
        firc_purge_paths_t p = paths_of(&f);
        firc_purge_report_t rep;
        ASSERT_EQ(FIRC_OK, firc_purge(f.ipt4, f.ipt6, f.rtnl, NULL, NULL, "FIRC_", NULL, release ? NULL : &p, &rep));
        ASSERT_FALSE(firc_fake_ipt_chain_exists(f.fake6, "filter", "FIRC_REDIRIN"));
        ASSERT_EQ_FMT((size_t)0, count_rule(f.fake6, "filter", "INPUT", jump, 2), "%zu");
        ASSERT_EQ_FMT((size_t)1, count_rule(f.fake6, "filter", "INPUT", foreign, 4), "%zu");
        down(&f);
    }
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(tmpdirs_teardown, NULL);
    RUN_TEST(nothing_of_ours_is_left_and_nothing_of_anyone_elses_is_touched);
    RUN_TEST(the_input_accept_chain_and_its_jump_are_removed_and_a_foreign_input_rule_stays);
    RUN_TEST(the_guard_goes_first_and_leaves_the_raw_tables_empty);
    RUN_TEST(a_raced_iptables_write_is_retried);
    RUN_TEST(a_route_the_kernel_will_not_delete_is_reported_not_hidden);
    RUN_TEST(a_route_still_there_after_a_tolerated_delete_is_reported);
    RUN_TEST(a_rule_the_kernel_will_not_delete_fails_the_purge);
    RUN_TEST(a_file_that_cannot_be_removed_fails_the_purge);
    RUN_TEST(every_step_runs_whatever_the_earlier_ones_did);
    RUN_TEST(without_netlink_the_chains_still_go);
    RUN_TEST(the_refused_table_dumps_go_with_the_purge);
    RUN_TEST(without_an_ipv6_engine_the_ipv4_tables_still_go);
    RUN_TEST(the_flows_of_ours_go_and_the_others_stay);
    RUN_TEST(more_flows_than_one_pass_holds_all_go);
    RUN_TEST(with_the_chains_still_there_the_flows_get_one_pass);
    RUN_TEST(a_flow_the_kernel_will_not_delete_fails_the_release_and_stops_nothing);
    RUN_TEST(the_chains_are_gone_before_the_flows);
    RUN_TEST(a_release_takes_the_kernel_state_and_leaves_the_files);
    RUN_TEST(the_firmware_s_copies_of_the_pool_route_go_too);
    RUN_TEST(a_copy_made_during_the_purge_goes_too);
    RUN_TEST(a_copy_written_after_a_release_is_found_by_the_next);
    RUN_TEST(the_last_run_file_goes_only_with_a_clean_kernel);
    RUN_TEST(a_copy_that_would_not_go_is_found_by_the_next_purge);
    RUN_TEST(a_killed_daemon_s_group_routes_are_counted);
    RUN_TEST(the_sweep_helper_with_an_empty_keep_takes_every_set_of_ours);
    RUN_TEST(purge_destroys_the_sets_and_counts_them);
    RUN_TEST(purge_with_a_busy_set_exits_nonzero);
    RUN_TEST(a_kernel_without_ip_set_has_no_sets_to_sweep);
    RUN_TEST(a_purge_beside_a_running_daemon_touches_nothing);
    RUN_TEST(a_purge_takes_the_lock_it_runs_under);
    RUN_TEST(a_lock_error_that_is_not_a_refusal_still_purges);
    GREATEST_MAIN_END();
}
