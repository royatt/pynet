# Vendored binaries

## `iperf3` (static x86_64 build)

Fallback iperf3 for `tests/test_netns_wifi_iperf.py` on machines
without an iperf3 install.  Resolution order in the test: `$PYNET_IPERF3`
-> `iperf3` on `$PATH` -> this file.

Built 2026-12-12 from the esnet/iperf **3.16** release tarball:

```bash
curl -fsSL -O https://github.com/esnet/iperf/releases/download/3.16/iperf-3.16.tar.gz
tar xzf iperf-3.16.tar.gz && cd iperf-3.16
./configure LDFLAGS=-static && make
# libtool links the program against the shared libiperf despite -static,
# so relink manually from the static library:
gcc -static -O2 -o iperf3 src/iperf3-main.o src/.libs/libiperf.a \
    -lssl -lcrypto -lpthread -lm
strip iperf3
```

Build requirements: gcc, make, `libc6-dev` (static glibc), `libssl-dev`.
The binary is statically linked (glibc + OpenSSL), stripped, ~5.3 MB.
Statically-linked glibc warns about `getaddrinfo`/NSS at link time; the
test only uses IP literals, so no NSS path is taken.
