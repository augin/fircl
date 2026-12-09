# Building firc

firc ships as a `.deb` for Debian Linux. The supported targets are `amd64`
and `arm64`; `TARGET` in `.config` picks one, `config/debian/` holds the
per-target files.

## Configure

```sh
cp .config.example .config
```

`.config` sets `TARGET` (`amd64` or `arm64`) and optionally `CROSS_COMPILE`
(a toolchain prefix such as `aarch64-linux-gnu-`) and `SYSROOT`. With both
left empty the backend is built for the host, which is what the tests use.
A cross build for arm64 from an amd64 host looks like this in `.config`:

```
TARGET=arm64
CROSS_COMPILE=aarch64-linux-gnu-
SYSROOT=/path/to/arm64-sysroot
```

## Build and package

From the repository root:

```sh
make all              # download dependencies, build, package
make build            # backend and frontend only
make build_backend    # the C daemon and the tunvless client
make build_frontend   # the Svelte WebUI only
make package          # the .deb (package_deb)
make clean            # remove all build artifacts
make clear            # remove the build dir for the current TARGET and the frontend dist
```

`make package` is `package_deb`: it assembles the root tree and packs it with
`dpkg-deb`. Build output lands in `.build/<TARGET>/`, the package in
`.build/firc_<version>-<revision>_<TARGET>.deb`. Building the backend also
fetches the libraries tunvless vendors (ngtcp2, wolfSSL, zlib, brotli, zstd).

## Backend

The daemon is C11 in `src/backend-c/`. Build dependencies (Debian package
names): `build-essential`, `libyaml-dev`, `libpcre2-dev`, `libmnl-dev`,
`libcjson-dev`, `libcurl4-openssl-dev`, `zlib1g-dev`. From `src/backend-c/`:

```sh
make                          # build/host/fircd and the test tools
make test                     # unit tests, one binary per tests/unit/test_*.c
make sanitize                 # unit tests under ASan + UBSan
make static_analysis          # clang-tidy + cppcheck
make fuzz FUZZ_RUNS=200000    # libFuzzer targets (needs clang)
```

One unit test binary, or one case in it:

```sh
make build/host/tests/test_match && build/host/tests/test_match
build/host/tests/test_match -t some_test_name
```

The differential suite compares the daemon against snapshots in
`tests/differential/golden/`. Part of it needs real iptables and `/run`;
a user namespace gives it both without root:

```sh
T=$(mktemp -d); mkdir -p "$T/up" "$T/work"
unshare -Urmn sh -c "mount -t tmpfs tmpfs /run; ip link set lo up; \
  mount -t overlay overlay -o lowerdir=/etc,upperdir=$T/up,workdir=$T/work /etc; \
  cd $PWD && sh tests/differential/run_diff.sh"
rm -rf "$T"
```

## Frontend

The WebUI is Svelte 5 + TypeScript in `src/frontend/`. It needs Node.js
and npm; the mock backend and the unit tests also need Deno.

```sh
cd src/frontend
npm ci
npm run dev:backend     # mock API (dev/backend-mock.ts)
npm run dev:frontend    # Vite dev server, in a second terminal
npm run build           # production build into dist/
npm run check           # svelte-check + tsc
npm run format          # Prettier
npm run format:check    # Prettier, check only
npm run test:unit       # Deno unit tests
npm run test:e2e        # Playwright end-to-end tests
```
