#ifndef FIRC_TUNVLESS_NAME_H
#define FIRC_TUNVLESS_NAME_H

#include <stdbool.h>

/* N of a canonical tunvless<N> (N 0..99), no leading zero, else -1. */
int firc_tundev_name_index(const char *name);

#endif