#!/bin/sh
# The check every change must pass, run inside the builder image:
#   sh tools/cargo.sh sh tools/check.sh          everything
#   sh tools/cargo.sh sh tools/check.sh quick    no UI build, no cross builds
set -eu
mode="${1:-full}"
echo "== names: no old name, no wrong form"
# Two guards over every file git lists (tracked, and new files it does not ignore) but the *.pem
# files. In a worktree, whose .git names a folder outside the builder, the files are every file
# but the folders .gitignore names.
# - The old names, in any case. The patterns are written in pieces, so that this file passes.
# - The wrong forms: the brand as a domain that is not ours, the brand domain with the old ending
#   or a placeholder ending, the placeholders with the brand in them, and the paid service under
#   its old word.
old='s[m]home|h[o]meao|k[o]tanahome'
wrong='(my)?homesm[.](com|si)([^a-z0-9]|$)|home-sm[.](si|example|test)([^a-z0-9]|$)|homesm[.](example|test)([^a-z0-9]|$)|homesm-homes[.](example|test)|homesm-c[l]oud'
names=$(mktemp)
if ! git ls-files -co --exclude-standard -z >"$names" 2>/dev/null; then
  find . \( -path ./.git -o -path ./target -o -path ./out -o -path ./work -o -name node_modules \
    -o -path ./ui/dist \) -prune -o -type f ! -name .credentials -print0 | sed -z 's|^\./||' >"$names"
fi
tr '\0' '\n' <"$names" | grep -v -E '\.pem$' | tr '\n' '\0' >"$names.read"
found=$(xargs -0 -r grep -H -I -n -i -E -- "$old" <"$names.read" 2>/dev/null | sed 's/^/old name: /'
  xargs -0 -r grep -H -I -n -i -E -- "$wrong" <"$names.read" 2>/dev/null | sed 's/^/wrong form: /')
count=$(tr -cd '\0' <"$names.read" | wc -c)
rm -f "$names" "$names.read"
if [ -n "$found" ]; then
  printf '%s\n' "$found" >&2
  exit 1
fi
echo "no old name and no wrong form in $count files"
echo "== format"
cargo fmt --all -- --check
echo "== generated data model is current"
python3 tools/gen_model.py --check
echo "== clippy"
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --all-targets --features homesm-module -- -D warnings
echo "== tests"
cargo test --workspace -q
if [ "$mode" = "quick" ]; then
  exit 0
fi
echo "== UI"
(cd ui && npm ci --no-audit --no-fund && npm run build)
echo "== SMHUB (riscv64 musl) and Windows builds"
cargo zigbuild --release --target riscv64gc-unknown-linux-musl --features homesm-module
cargo zigbuild --release --target x86_64-pc-windows-gnu
echo "check passed"
