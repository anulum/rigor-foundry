#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — regenerate the Cargo manifest-path fixtures with pinned Cargo releases
# Usage: generate-cargo-paths.sh EMPTY_OUTPUT_DIRECTORY RUSTUP_HOME (the rustup home holds the pinned toolchains,
# installed with `rustup toolchain install <version> --profile minimal`; needs network access to crates.io). Each
# release locks one workspace whose sourceless lockfile entries come from every manifest form: two members, a path
# dependency inside the repository that is not a member, a path dependency outside it, and a `[patch.crates-io]` path
# that replaces a registry crate. Member b was locked on its own before it joined the workspace, so its own Cargo.lock
# is the one Cargo ignores. Cargo's own member list is recorded: a path dependency under the workspace root joins
# the workspace. A copy whose lockfile has the source and checksum of a registry entry removed records Cargo's own
# verdict with `--locked`.
set -euo pipefail
R="${1:?usage: generate-cargo-paths.sh EMPTY_OUTPUT_DIRECTORY RUSTUP_HOME}"
RH="${2:?usage: generate-cargo-paths.sh EMPTY_OUTPUT_DIRECTORY RUSTUP_HOME}"
mkdir -p "$R"
if [ -n "$(ls -A "$R")" ]; then echo "refusing: $R is not empty" >&2; exit 2; fi
cd "$R"
export CARGO_TERM_COLOR=never RUSTUP_HOME="$RH"
bin() { echo "$RH/toolchains/$1-x86_64-unknown-linux-gnu/bin"; }

# One pinned Cargo release in one directory, with its own Cargo home.
cargo_run() {
  local release=$1 dir=$2
  shift 2
  (cd "$dir" && CARGO_HOME="$R/cargo-home-$release" PATH="$(bin "$release"):$PATH" cargo "$@" < /dev/null)
}

# A library crate with an empty lib.rs.
crate() {
  local dir=$1 name=$2 version=$3
  mkdir -p "$dir/src"
  printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2021"\n' "$name" "$version" > "$dir/Cargo.toml"
  : > "$dir/src/lib.rs"
}

# Cargo's own verdict on one directory: the command, its exit status and what it printed, with the output directory
# written as <output> so that runs in different directories compare. With KEEP=stdout the standard output is kept;
# otherwise only the diagnostics on standard error are.
verdict() {
  local keep=$1 release=$2 dir=$3 file=$4
  shift 4
  local status=0 output
  if [ "$keep" = stdout ]; then
    output=$(cargo_run "$release" "$dir" "$@" 2>&1) || status=$?
  else
    output=$(cargo_run "$release" "$dir" "$@" 2>&1 > /dev/null) || status=$?
  fi
  printf 'cargo %s %s\nexit status: %s\n%s\n' "$release" "$*" "$status" "${output//"$R"/<output>}" > "$file"
}

crate "$R/outside-crate" outside 0.1.0
for release in 1.83.0 1.100.0; do
  w="$R/cargo-$release-workspace"; mkdir -p "$w"
  # Member b first, on its own, as a crate that later joined the workspace.
  crate "$w/crates/b" b 0.1.0
  printf '\n[dependencies]\nitoa = "=1.0.11"\n' >> "$w/crates/b/Cargo.toml"
  cargo_run "$release" "$w/crates/b" generate-lockfile > "$R/cargo-$release-b.log" 2>&1 \
    || { tail -20 "$R/cargo-$release-b.log"; exit 1; }
  crate "$w/crates/a" a 0.1.0
  cat >> "$w/crates/a/Cargo.toml" <<'TOML'

[dependencies]
b = { path = "../b" }
inrepo = { path = "../../vendor/inrepo" }
outside = { path = "../../../outside-crate" }
itoa = "=1.0.11"
ryu = "1"
TOML
  crate "$w/vendor/inrepo" inrepo 0.1.0
  crate "$w/vendor/ryu" ryu 1.0.99
  cat > "$w/Cargo.toml" <<'TOML'
[workspace]
members = ["crates/a", "crates/b"]
resolver = "2"

[patch.crates-io]
ryu = { path = "vendor/ryu" }
TOML
  cargo_run "$release" "$w" generate-lockfile > "$R/cargo-$release-workspace.log" 2>&1 \
    || { tail -20 "$R/cargo-$release-workspace.log"; exit 1; }
  verdict stderr "$release" "$w" "$w/verdict-locked.txt" metadata --locked --format-version 1
  verdict stdout "$release" "$w/crates/b" "$w/verdict-member-b-root.txt" locate-project --workspace --message-format plain
  # Cargo's own member list: a path dependency under the workspace root joins the workspace (`find_path_deps`).
  status=0
  members=$(cargo_run "$release" "$w" metadata --offline --locked --format-version 1 --no-deps 2> /dev/null \
    | python3 -I -c 'import json, sys
d = json.load(sys.stdin)
for p in sorted(d["packages"], key=lambda p: p["manifest_path"]):
    member = p["id"] in d["workspace_members"]
    print(p["name"], p["version"], p["manifest_path"].replace(d["workspace_root"] + "/", ""), "member" if member else "")
') || status=$?
  printf 'cargo %s metadata --offline --locked --format-version 1 --no-deps (packages and members)\nexit status: %s\n%s\n' \
    "$release" "$status" "$members" > "$w/verdict-members.txt"
  (cd "$w" && printf '%s\nsha256 %s Cargo.lock\nsha256 %s crates/b/Cargo.lock\n' \
    "$(PATH="$(bin "$release"):$PATH" cargo --version)" "$(sha256sum Cargo.lock | cut -c1-64)" \
    "$(sha256sum crates/b/Cargo.lock | cut -c1-64)" > GENERATED_BY.txt)
  # The same workspace with the registry entry itoa's source and checksum removed by hand.
  s="$R/cargo-$release-stripped"; cp -R "$w/." "$s/"
  rm -f -- "$s/verdict-locked.txt" "$s/verdict-member-b-root.txt" "$s/verdict-members.txt" "$s/GENERATED_BY.txt"
  python3 -I - "$s/Cargo.lock" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
blocks = path.read_text(encoding="utf-8").split("\n\n")
edited = 0
for index, block in enumerate(blocks):
    if block.startswith('[[package]]\nname = "itoa"\n'):
        lines = [line for line in block.split("\n") if not line.startswith(("source = ", "checksum = "))]
        blocks[index] = "\n".join(lines)
        edited += 1
if edited != 1:
    raise SystemExit(f"expected one itoa entry, found {edited}")
path.write_text("\n\n".join(blocks), encoding="utf-8")
PY
  verdict stderr "$release" "$s" "$s/verdict-locked.txt" metadata --locked --format-version 1
  echo "== $release"; cat "$w/GENERATED_BY.txt"; head -3 "$w/verdict-locked.txt" "$w/verdict-member-b-root.txt" \
    "$s/verdict-locked.txt"; cat "$w/verdict-members.txt"
done
