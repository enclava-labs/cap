FROM rust:1.88-bookworm@sha256:af306cfa71d987911a781c37b59d7d67d934f49684058f96cf72079c3626bfe0 AS cargo-chef
ARG TARGETARCH
COPY scripts/install-cargo-chef.sh /usr/local/bin/install-cargo-chef.sh
RUN sh /usr/local/bin/install-cargo-chef.sh "$TARGETARCH" && cargo-chef --version

FROM cargo-chef AS planner
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY vendor/ vendor/
COPY crates/ crates/
RUN cargo chef prepare --recipe-path recipe.json

# GHA exports layers, not cache mounts: cooked dependencies stay in this
# layer so source-only crate changes reuse them (same pattern as enclava-api).
FROM cargo-chef AS dependencies
ARG BUILD_PROFILE=release

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      clang \
      libclang-dev \
      libcryptsetup-dev \
      musl-tools \
      pkg-config && \
    rm -rf /var/lib/apt/lists/*

RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /app
COPY --from=planner /app/recipe.json recipe.json
COPY vendor/ vendor/
RUN if [ "${BUILD_PROFILE}" = "release" ]; then \
      cargo chef cook --locked --release -p enclava-init --features prod-strict --bin enclava-init --bin enclava-log-relay && \
      cargo chef cook --locked --release -p enclava-wait-exec --features prod-strict --target x86_64-unknown-linux-musl; \
    elif [ "${BUILD_PROFILE}" = "debug" ]; then \
      cargo chef cook --locked -p enclava-init --bin enclava-init --bin enclava-log-relay && \
      cargo chef cook --locked -p enclava-wait-exec --target x86_64-unknown-linux-musl; \
    else \
      echo "unsupported BUILD_PROFILE=${BUILD_PROFILE}; expected debug or release" >&2; \
      exit 1; \
    fi

FROM dependencies AS builder
ARG BUILD_PROFILE=release

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY crates ./crates

# Binaries only in the layer diff: deleting target/ in the same RUN keeps
# the gha cache export off the per-commit compile tree.
RUN if [ "${BUILD_PROFILE}" = "release" ]; then \
      cargo build --locked --release -p enclava-init --features prod-strict --bin enclava-init && \
      cargo build --locked --release -p enclava-init --features prod-strict --bin enclava-log-relay && \
      cargo build --locked --release -p enclava-wait-exec --features prod-strict --target x86_64-unknown-linux-musl && \
      mkdir -p /out && \
      cp target/release/enclava-init /out/enclava-init && \
      cp target/release/enclava-log-relay /out/enclava-log-relay && \
      cp target/x86_64-unknown-linux-musl/release/enclava-wait-exec /out/enclava-wait-exec && \
      rm -rf target; \
    elif [ "${BUILD_PROFILE}" = "debug" ]; then \
      cargo build --locked -p enclava-init --bin enclava-init && \
      cargo build --locked -p enclava-init --bin enclava-log-relay && \
      cargo build --locked -p enclava-wait-exec --target x86_64-unknown-linux-musl && \
      mkdir -p /out && \
      cp target/debug/enclava-init /out/enclava-init && \
      cp target/debug/enclava-log-relay /out/enclava-log-relay && \
      cp target/x86_64-unknown-linux-musl/debug/enclava-wait-exec /out/enclava-wait-exec && \
      rm -rf target; \
    else \
      echo "unsupported BUILD_PROFILE=${BUILD_PROFILE}; expected debug or release" >&2; \
      exit 1; \
    fi

FROM debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8 AS runtime-root

# cap#242: cryptsetup >= 2.8.1 floor (null keyslot ciphers rejected for
# nonempty passwords). Debian bookworm ships 2.6.x and the trixie/sid debs
# require glibc >= 2.38 (bookworm has 2.36), so build 2.8.8 from upstream
# source, downloaded at build time and verified against the pinned sha256
# (same pattern as the FRP tarball in the debian-ssh-frp template, #241).
# The binary links against the freshly-built libcryptsetup.so.12 plus
# bookworm runtime libs that are already present (libargon2, libblkid,
# libdevmapper, libjson-c, libpopt, libssl3, libuuid1), so only the two
# build artifacts are installed.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      curl \
      libargon2-dev \
      libblkid-dev \
      libc6-dev \
      libdevmapper-dev \
      libjson-c-dev \
      libpopt-dev \
      libssl-dev \
      libuuid1 \
      pkg-config; \
    curl -fsSL -o /tmp/cryptsetup-2.8.8.tar.xz \
      https://www.kernel.org/pub/linux/utils/cryptsetup/v2.8/cryptsetup-2.8.8.tar.xz; \
    echo "3acfa685f2dd7fcc832e0b77bc7093aa7da554a51ce8dafbb4138eaa854eee35  /tmp/cryptsetup-2.8.8.tar.xz" | sha256sum -c -; \
    cd /tmp; \
    tar -xf cryptsetup-2.8.8.tar.xz; \
    cd cryptsetup-2.8.8; \
    ./configure \
      --disable-static \
      --disable-nls \
      --disable-asciidoc \
      --disable-ssh-token \
      --disable-veritysetup \
      --disable-integritysetup \
      --disable-kernel_crypto \
      --enable-static-cryptsetup; \
    make -j"$(nproc)" cryptsetup; \
    install -m 0755 .libs/cryptsetup /usr/local/sbin/cryptsetup; \
    install -m 0755 .libs/libcryptsetup.so.12* /usr/local/lib/; \
    ldconfig; \
    /usr/local/sbin/cryptsetup --version; \
    cd /; \
    rm -rf /tmp/cryptsetup-2.8.8 /tmp/cryptsetup-2.8.8.tar.xz; \
    apt-get purge -y build-essential libargon2-dev libblkid-dev libc6-dev libdevmapper-dev libjson-c-dev libpopt-dev libssl-dev pkg-config curl; \
    apt-get autoremove -y; \
    rm -rf /var/lib/apt/lists/*; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      libargon2-1 \
      libblkid1 \
      libdevmapper1.02.1 \
      libjson-c5 \
      libpopt0 \
      libssl3 \
      libuuid1; \
    rm -rf /var/lib/apt/lists/*; \
    ldd /usr/local/sbin/cryptsetup | tee /dev/stderr | grep -q "not found" && exit 1 || true; \
    /usr/local/sbin/cryptsetup --version

# cryptsetup 2.8.8 supersedes bookworm's cryptsetup-bin (2.6.x); only the
# runtime library of the distro package is still needed (enclava-init links
# libcryptsetup.so.12 — the 2.8.8 build above satisfies it via ldconfig).
# The pinned base digest alone lags bookworm-security (glibc, util-linux,
# libpam, libzstd, zlib, apt ship fixes the base image does not carry yet),
# so upgrade what the base and the cryptsetup step installed. This runs
# before the ldd proof below: an ABI break fails the build, not the guest boot.
RUN apt-get update && \
    apt-get -y upgrade && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      e2fsprogs && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/enclava-init /usr/local/bin/enclava-init
COPY --from=builder /out/enclava-log-relay /usr/local/bin/enclava-log-relay
COPY --from=builder /out/enclava-wait-exec /usr/local/bin/enclava-wait-exec

# cap#244 review: prove every NEEDED library of the runtime binaries is
# present in the final image; the build fails here rather than the guest
# failing at boot with a missing .so. enclava-wait-exec is statically linked
# (musl), where ldd exits nonzero with "not a dynamic executable" — that is
# a pass, not a failure.
RUN set -eux; \
    for bin in /usr/local/bin/enclava-init \
               /usr/local/bin/enclava-log-relay \
               /usr/local/bin/enclava-wait-exec; do \
        if ldd "$bin" 2>&1 | tee /dev/stderr | grep -q "not a dynamic executable"; then \
            continue; \
        fi; \
        if ldd "$bin" 2>&1 | grep -q "not found"; then \
            echo "missing NEEDED library for $bin" >&2; \
            exit 1; \
        fi; \
    done

# The published image carries only what the guest runs. Every unpacked image
# byte sits in pinned guest RAM (guest pull keeps layers on a tmpfs), and the
# Debian userland was about 70 of this image's 100 MiB there. The stage above
# stays the place where packages are installed, upgraded and proven with ldd;
# this step collects the runtime closure from it:
#   - the three binaries, cryptsetup and mkfs.ext4 with every NEEDED library
#     (resolved by ldd, so the loader and glibc come from the same upgraded
#     userland), plus OpenSSL's provider modules, which libcrypto dlopens;
#   - the loader cache (libcryptsetup lives in /usr/local/lib), mke2fs.conf,
#     the CA bundle and the dpkg status of the packages the
#     copied files belong to, so image scanners still see their versions.
RUN set -eux; \
    root=/rootfs; \
    mkdir -p "$root/usr/local/bin" "$root/usr/local/sbin" "$root/usr/sbin" "$root/etc/ssl/certs" \
             "$root/var/lib/dpkg/status.d" "$root/tmp" "$root/run" "$root/bin"; \
    chmod 1777 "$root/tmp"; \
    cp -a /usr/local/bin/enclava-init /usr/local/bin/enclava-log-relay /usr/local/bin/enclava-wait-exec "$root/usr/local/bin/"; \
    cp -a /usr/local/sbin/cryptsetup "$root/usr/local/sbin/"; \
    cp -L /usr/sbin/mkfs.ext4 "$root/usr/sbin/mkfs.ext4"; \
    cp -a /etc/mke2fs.conf "$root/etc/"; \
    cp -a /etc/ld.so.cache "$root/etc/"; \
    cp -L /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/"; \
    printf 'root:x:0:0:root:/:/bin/sh\n' > "$root/etc/passwd"; \
    printf 'root:x:0:\n' > "$root/etc/group"; \
    : > /tmp/libs; \
    for bin in /usr/local/bin/enclava-init /usr/local/bin/enclava-log-relay \
               /usr/local/sbin/cryptsetup /usr/sbin/mkfs.ext4; do \
        ldd "$bin" | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' >> /tmp/libs; \
    done; \
    ossl="$(dirname "$(grep -m1 'libcrypto\.so' /tmp/libs)")/ossl-modules"; \
    if [ -d "$ossl" ]; then find "$ossl" -name '*.so' >> /tmp/libs; fi; \
    sort -u /tmp/libs | while read -r lib; do \
        mkdir -p "$root$(dirname "$lib")"; \
        cp -L "$lib" "$root$lib"; \
    done; \
    : > /tmp/pkgs; \
    for path in $(sort -u /tmp/libs) /sbin/mke2fs /usr/sbin/update-ca-certificates; do \
        if ! owner="$(dpkg -S "$path" 2>/dev/null)" && \
           ! owner="$(dpkg -S "/usr$path" 2>/dev/null)" && \
           ! owner="$(dpkg -S "${path#/usr}" 2>/dev/null)"; then \
            echo "no package owns $path (built from source in this stage)" >&2; \
            continue; \
        fi; \
        printf '%s\n' "$owner" | cut -d: -f1 >> /tmp/pkgs; \
    done; \
    sort -u /tmp/pkgs | while read -r pkg; do \
        dpkg-query -s "$pkg" > "$root/var/lib/dpkg/status.d/$pkg"; \
    done; \
    ls "$root/var/lib/dpkg/status.d" | tr '\n' ' '; \
    du -sh "$root"

FROM busybox:1.37.0-musl@sha256:ab3c17bffe320906cb217e1ef8d840a2c188a4a133b53216f6f10acb6360981d AS busybox

FROM scratch

# Static busybox: /bin/sh and the handful of applets the enclava-tools init
# container and enclava-init use (cp, chmod, install, printf, mkfifo).
COPY --from=busybox /bin/busybox /bin/busybox
RUN ["/bin/busybox", "--install", "-s", "/bin"]
COPY --from=runtime-root /rootfs/ /

# The same proof as above, in the image that ships: the loader resolves every
# NEEDED library of each dynamic binary, and the two tools run.
RUN set -eux; \
    for bin in /usr/local/bin/enclava-init /usr/local/bin/enclava-log-relay \
               /usr/local/sbin/cryptsetup /usr/sbin/mkfs.ext4; do \
        if LD_TRACE_LOADED_OBJECTS=1 "$bin" | tee /dev/stderr | grep -q "not found"; then \
            echo "missing NEEDED library for $bin" >&2; exit 1; \
        fi; \
    done; \
    /usr/local/sbin/cryptsetup --version; \
    /usr/sbin/mkfs.ext4 -V; \
    test -x /usr/local/bin/enclava-wait-exec; \
    for applet in sh cp chmod install printf mkfifo; do test -x "/bin/$applet"; done

ENTRYPOINT ["/usr/local/bin/enclava-init"]
