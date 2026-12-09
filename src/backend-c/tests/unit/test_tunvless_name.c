#include "greatest.h"

#include <stddef.h>

#include "firc/tunvless_name.h"

/* Catches: a non-canonical or out-of-range device given a number, or a canonical one refused. */
TEST only_a_canonical_tunvless_device_has_a_number(void) {
    ASSERT_EQ(0, firc_tundev_name_index("tunvless0"));
    ASSERT_EQ(3, firc_tundev_name_index("tunvless3"));
    ASSERT_EQ(42, firc_tundev_name_index("tunvless42"));
    ASSERT_EQ(99, firc_tundev_name_index("tunvless99"));
    ASSERT_EQ(-1, firc_tundev_name_index("tunvless100"));
    ASSERT_EQ(-1, firc_tundev_name_index("tunvless03"));
    ASSERT_EQ(-1, firc_tundev_name_index("tunvless00"));
    ASSERT_EQ(-1, firc_tundev_name_index("tunvless"));
    ASSERT_EQ(-1, firc_tundev_name_index("tunvless3a"));
    ASSERT_EQ(-1, firc_tundev_name_index("tunvless-1"));
    ASSERT_EQ(-1, firc_tundev_name_index("Tunvless3"));
    ASSERT_EQ(-1, firc_tundev_name_index("eth0"));
    ASSERT_EQ(9, firc_tundev_name_index("tunvless9"));
    ASSERT_EQ(-1, firc_tundev_name_index("tunvless01"));
    ASSERT_EQ(-1, firc_tundev_name_index(""));
    ASSERT_EQ(-1, firc_tundev_name_index("tunvlessx"));
    ASSERT_EQ(-1, firc_tundev_name_index(NULL));
    PASS();
}

/* Catches: a leftover stem numbered again: opkgtun devices are gone, their names are not tunnel devices. */
TEST an_opkgtun_device_has_no_number(void) {
    ASSERT_EQ(-1, firc_tundev_name_index("opkgtun0"));
    ASSERT_EQ(-1, firc_tundev_name_index("opkgtun3"));
    ASSERT_EQ(-1, firc_tundev_name_index("opkgtun10"));
    ASSERT_EQ(-1, firc_tundev_name_index("opkgtun16"));
    ASSERT_EQ(-1, firc_tundev_name_index("opkgtun"));
    ASSERT_EQ(-1, firc_tundev_name_index("opkgtunx"));
    ASSERT_EQ(3, firc_tundev_name_index("tunvless3"));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(only_a_canonical_tunvless_device_has_a_number);
    RUN_TEST(an_opkgtun_device_has_no_number);
    GREATEST_MAIN_END();
}