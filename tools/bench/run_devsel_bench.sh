#!/bin/sh
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BACKEND="${BACKEND:-$REPO/src/backend-c}"  # another tree's, to run the same bench against it
BIN="${BIN:-$REPO/.build/bench/devselbench}"
SIZES="${SIZES:-8 50 128 250 1000}"
LAYOUTS="${LAYOUTS:-spread lan24}"
ITERS="${ITERS:-2000000}"
CC="${CC:-cc}"

mkdir -p "$(dirname "$BIN")" || exit 1
$CC -O2 -std=c11 -D_POSIX_C_SOURCE=200809L -I"$BACKEND/include" -o "$BIN" \
    "$REPO/tools/bench/devselbench.c" \
    "$BACKEND/src/rules/devices.c" \
    "$BACKEND/src/fakeip/addr.c" \
    "$BACKEND/src/util/err.c" || exit 1

echo "# $(uname -sm), $($CC --version | head -1)"
for layout in $LAYOUTS; do
    for n in $SIZES; do "$BIN" "$n" "$ITERS" "$layout" || exit 1; done
done
