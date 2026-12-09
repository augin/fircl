#include "greatest.h"
#include "tmpdirs.h"

#include <stdio.h>
#include <string.h>

#include "firc/router_id.h"

static void write_file(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    if (f == NULL) { return; }
    fputs(text, f);
    fclose(f);
}

static void read_file(const char *path, char *out, size_t cap) {
    out[0] = '\0';
    FILE *f = fopen(path, "r");
    if (f == NULL) { return; }
    if (fgets(out, (int)cap, f) == NULL) { out[0] = '\0'; }
    fclose(f);
}

static bool is_id(const char *s) {
    return strlen(s) == 16 && strspn(s, "0123456789abcdef") == 16;
}

TEST from_serial_is_sixteen_hex_that_repeat(void) {
    char a[17], b[17], c[17];
    firc_router_id_from_serial("SN-123", a);
    firc_router_id_from_serial("SN-123", b);
    firc_router_id_from_serial("SN-124", c);
    ASSERT(is_id(a));
    ASSERT_STR_EQ(a, b);
    ASSERT(strcmp(a, c) != 0);
    PASS();
}

TEST a_stored_id_wins_over_the_machine_id(void) {
    char dir[] = "/tmp/firc-rid-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char stored[128], machine[128], osr[128], dmi[128];
    snprintf(stored, sizeof stored, "%s/hwid", dir);
    snprintf(machine, sizeof machine, "%s/machine-id", dir);
    snprintf(osr, sizeof osr, "%s/os-release", dir);
    snprintf(dmi, sizeof dmi, "%s/product", dir);
    write_file(stored, "0123456789abcdef\n");
    write_file(machine, "11111111111111111111111111111111\n");
    firc_router_id_set_files_for_test(machine, osr, dmi);

    firc_router_id_t id;
    firc_router_id_local(&id, stored);
    ASSERT_STR_EQ("0123456789abcdef", id.hwid);
    firc_router_id_set_files_for_test(NULL, NULL, NULL);
    PASS();
}

TEST an_absent_id_is_derived_from_the_machine_id_and_stored(void) {
    char dir[] = "/tmp/firc-rid-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char stored[128], machine[128], osr[128], dmi[128];
    snprintf(stored, sizeof stored, "%s/hwid", dir);
    snprintf(machine, sizeof machine, "%s/machine-id", dir);
    snprintf(osr, sizeof osr, "%s/os-release", dir);
    snprintf(dmi, sizeof dmi, "%s/product", dir);
    write_file(machine, "11111111111111111111111111111111\n");
    firc_router_id_set_files_for_test(machine, osr, dmi);

    firc_router_id_t id;
    firc_router_id_local(&id, stored);
    ASSERT(is_id(id.hwid));

    char expect[17];
    firc_router_id_from_serial("11111111111111111111111111111111", expect);
    ASSERT_STR_EQ(expect, id.hwid);

    char again[17];
    read_file(stored, again, sizeof again);
    again[strcspn(again, "\n")] = '\0';
    ASSERT_STR_EQ(expect, again);

    /* The next run reads the stored one back. */
    firc_router_id_t id2;
    firc_router_id_local(&id2, stored);
    ASSERT_STR_EQ(expect, id2.hwid);
    firc_router_id_set_files_for_test(NULL, NULL, NULL);
    PASS();
}

TEST without_a_machine_id_an_id_is_made_at_random_and_stored(void) {
    char dir[] = "/tmp/firc-rid-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char stored[128], osr[128], dmi[128];
    snprintf(stored, sizeof stored, "%s/hwid", dir);
    snprintf(osr, sizeof osr, "%s/os-release", dir);
    snprintf(dmi, sizeof dmi, "%s/product", dir);
    firc_router_id_set_files_for_test("/nonexistent/machine-id", osr, dmi);

    firc_router_id_t id;
    firc_router_id_local(&id, stored);
    ASSERT(is_id(id.hwid));

    char again[17];
    read_file(stored, again, sizeof again);
    again[strcspn(again, "\n")] = '\0';
    ASSERT_STR_EQ(id.hwid, again);
    firc_router_id_set_files_for_test(NULL, NULL, NULL);
    PASS();
}

TEST a_stored_file_that_holds_no_id_is_replaced(void) {
    char dir[] = "/tmp/firc-rid-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char stored[128], machine[128], osr[128], dmi[128];
    snprintf(stored, sizeof stored, "%s/hwid", dir);
    snprintf(machine, sizeof machine, "%s/machine-id", dir);
    snprintf(osr, sizeof osr, "%s/os-release", dir);
    snprintf(dmi, sizeof dmi, "%s/product", dir);
    write_file(stored, "nonsense\n");
    write_file(machine, "11111111111111111111111111111111\n");
    firc_router_id_set_files_for_test(machine, osr, dmi);

    firc_router_id_t id;
    firc_router_id_local(&id, stored);
    ASSERT(is_id(id.hwid));
    char again[17];
    read_file(stored, again, sizeof again);
    again[strcspn(again, "\n")] = '\0';
    ASSERT_STR_EQ(id.hwid, again);
    firc_router_id_set_files_for_test(NULL, NULL, NULL);
    PASS();
}

TEST the_release_comes_from_os_release_and_the_model_from_dmi(void) {
    char dir[] = "/tmp/firc-rid-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char stored[128], machine[128], osr[128], dmi[128];
    snprintf(stored, sizeof stored, "%s/hwid", dir);
    snprintf(machine, sizeof machine, "%s/machine-id", dir);
    snprintf(osr, sizeof osr, "%s/os-release", dir);
    snprintf(dmi, sizeof dmi, "%s/product", dir);
    write_file(osr, "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n");
    write_file(dmi, "PowerEdge R730\n");
    firc_router_id_set_files_for_test(machine, osr, dmi);

    firc_router_id_t id;
    firc_router_id_local(&id, stored);
    ASSERT_STR_EQ("13", id.release);
    ASSERT_STR_EQ("PowerEdge R730", id.model);
    firc_router_id_set_files_for_test(NULL, NULL, NULL);
    PASS();
}

TEST without_a_version_id_the_release_is_the_pretty_name(void) {
    char dir[] = "/tmp/firc-rid-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char stored[128], machine[128], osr[128], dmi[128];
    snprintf(stored, sizeof stored, "%s/hwid", dir);
    snprintf(machine, sizeof machine, "%s/machine-id", dir);
    snprintf(osr, sizeof osr, "%s/os-release", dir);
    snprintf(dmi, sizeof dmi, "%s/product", dir);
    write_file(osr, "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n");
    firc_router_id_set_files_for_test("/nonexistent/machine-id", osr, "/nonexistent/product");

    firc_router_id_t id;
    firc_router_id_local(&id, stored);
    ASSERT_STR_EQ("Debian GNU/Linux 13 (trixie)", id.release);
    ASSERT_STR_EQ("", id.model);
    firc_router_id_set_files_for_test(NULL, NULL, NULL);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(tmpdirs_teardown, NULL);
    RUN_TEST(from_serial_is_sixteen_hex_that_repeat);
    RUN_TEST(a_stored_id_wins_over_the_machine_id);
    RUN_TEST(an_absent_id_is_derived_from_the_machine_id_and_stored);
    RUN_TEST(without_a_machine_id_an_id_is_made_at_random_and_stored);
    RUN_TEST(a_stored_file_that_holds_no_id_is_replaced);
    RUN_TEST(the_release_comes_from_os_release_and_the_model_from_dmi);
    RUN_TEST(without_a_version_id_the_release_is_the_pretty_name);
    GREATEST_MAIN_END();
}
