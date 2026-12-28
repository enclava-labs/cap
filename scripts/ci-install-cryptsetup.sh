#!/usr/bin/env bash
# Installs the cryptsetup release the enclava-init image ships, for the LUKS
# storage tests in CI. The runner's distribution package is older than the
# floor enclava-init enforces (luks2_seal::MIN_CRYPTSETUP_VERSION).
#
# Usage: ci-install-cryptsetup.sh <cache-dir>
# Builds into <cache-dir> unless a previous build is there (CI restores the
# directory from its cache), then installs the binary and library under
# /usr/local. Keep the version, checksum and configure flags the same as in
# crates/enclava-init/Dockerfile.
set -euo pipefail

VERSION=2.8.8
SHA256=3acfa685f2dd7fcc832e0b77bc7093aa7da554a51ce8dafbb4138eaa854eee35
CACHE_DIR=${1:?cache directory}

if [ ! -x "$CACHE_DIR/cryptsetup" ]; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends \
    build-essential libargon2-dev libblkid-dev libdevmapper-dev \
    libjson-c-dev libpopt-dev libssl-dev uuid-dev pkg-config
  work=$(mktemp -d)
  curl -fsSL -o "$work/cryptsetup.tar.xz" \
    "https://www.kernel.org/pub/linux/utils/cryptsetup/v${VERSION%.*}/cryptsetup-$VERSION.tar.xz"
  echo "$SHA256  $work/cryptsetup.tar.xz" | sha256sum -c -
  tar -C "$work" -xf "$work/cryptsetup.tar.xz"
  (
    cd "$work/cryptsetup-$VERSION"
    ./configure \
      --disable-static \
      --disable-nls \
      --disable-asciidoc \
      --disable-ssh-token \
      --disable-veritysetup \
      --disable-integritysetup \
      --disable-kernel_crypto \
      --enable-static-cryptsetup
    make -j"$(nproc)" cryptsetup
    mkdir -p "$CACHE_DIR"
    cp -a .libs/cryptsetup .libs/libcryptsetup.so.12* "$CACHE_DIR/"
  )
  rm -rf "$work"
fi

sudo install -m 0755 "$CACHE_DIR/cryptsetup" /usr/local/sbin/cryptsetup
sudo cp -a "$CACHE_DIR"/libcryptsetup.so.12* /usr/local/lib/
sudo ldconfig
/usr/local/sbin/cryptsetup --version
