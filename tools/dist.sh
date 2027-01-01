#!/bin/sh
# Builds what people install into out/dist/, inside the builder image:
#   sh tools/cargo.sh sh tools/dist.sh            everything
#   sh tools/cargo.sh sh tools/dist.sh windows    one of: windows linux
# The web UI is built first and embedded into every program. Packages:
#   mtsm-<version>-windows-x86_64.zip    mtsm.exe, README.txt
#   mtsm-<version>-linux-<arch>.tar.gz   mtsm (static, musl), mtsm.service, mtsm.toml
#                                        for x86_64, aarch64 and riscv64 (SMHUB)
# Both hold LICENSE and THIRD-PARTY-LICENCES.txt, the licence texts of the libraries built in,
# which homesm-kit/packaging/licences.py collects.
# HomeSM's Matter module (no UI, no MQTT) is built by homesm-kit/packaging/module.sh.
set -eu
what="${1:-all}"
profile="${MTSM_PROFILE:-release}"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
out=out/dist
work=$(mktemp -d)
target_dir="${CARGO_TARGET_DIR:-target}"
mkdir -p "$out"
step() { echo "== $*"; }

step "web UI"
(cd ui && npm ci --no-audit --no-fund && npm run build)

step "licence texts of the libraries"
python3 -B homesm-kit/packaging/licences.py collect --title "mtsm $version" --package mtsm --npm ui \
    --targets "x86_64-pc-windows-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl riscv64gc-unknown-linux-musl" \
    --also "Cluster definitions of the Matter SDK, Apache-2.0=third_party/chip-zap/LICENSE" \
    --also "Cluster definitions of the Matter SDK, Apache-2.0=third_party/chip-zap/NOTICE" \
    --out "$work/THIRD-PARTY-LICENCES.txt"

build() { # <target>
    # ARM 64-bit links with rust-lld: rustc asks for the Cortex-A53 erratum fix
    # (--fix-cortex-a53-843419), which zig's linker refuses; zig still compiles the C code.
    if [ "$1" = aarch64-unknown-linux-musl ]; then
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS=-Clinker-flavor=ld.lld \
            cargo zigbuild --locked --profile "$profile" --target "$1" --bin mtsm
    else
        cargo zigbuild --locked --profile "$profile" --target "$1" --bin mtsm
    fi
}

if [ "$what" = all ] || [ "$what" = windows ]; then
    step "Windows (x86-64)"
    build x86_64-pc-windows-gnu
    d="$work/mtsm-$version-windows-x86_64"
    mkdir -p "$d"
    cp "$target_dir/x86_64-pc-windows-gnu/$profile/mtsm.exe" "$d/"
    cp packaging/windows/README.txt LICENSE "$work/THIRD-PARTY-LICENCES.txt" "$d/"
    rm -f "$out/mtsm-$version-windows-x86_64.zip"
    (cd "$work" && python3 -c "
import os, sys, zipfile
src = sys.argv[1]
with zipfile.ZipFile(sys.argv[2], 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for root, _, files in os.walk(src):
        for f in sorted(files):
            p = os.path.join(root, f)
            z.write(p, os.path.relpath(p, os.path.dirname(src)))
" "mtsm-$version-windows-x86_64" "$OLDPWD/$out/mtsm-$version-windows-x86_64.zip")
fi

if [ "$what" = all ] || [ "$what" = linux ]; then
    for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl riscv64gc-unknown-linux-musl; do
        arch="${target%%-*}"
        [ "$arch" = riscv64gc ] && arch=riscv64
        step "Linux ($arch)"
        build "$target"
        d="$work/mtsm-$version-linux-$arch"
        mkdir -p "$d"
        cp "$target_dir/$target/$profile/mtsm" "$d/"
        cp packaging/linux/mtsm.service packaging/mtsm.toml LICENSE "$work/THIRD-PARTY-LICENCES.txt" "$d/"
        tar --sort=name --owner=0 --group=0 -C "$work" -czf "$out/mtsm-$version-linux-$arch.tar.gz" "mtsm-$version-linux-$arch"
    done
fi

(cd "$out" && sha256sum $(ls mtsm-* 2>/dev/null | grep -v SHA256SUMS) > SHA256SUMS && echo "mtsm $version $commit $profile" > SOURCE)
rm -rf "$work"
ls -l "$out"
