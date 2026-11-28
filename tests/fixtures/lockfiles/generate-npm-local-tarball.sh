#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# Generate real local-tarball lockfiles and two ordinary package builds.
# Usage: generate-fixture.sh OUTPUT_DIRECTORY NODE NPM_CLI_JS
set -euo pipefail

out=${1:?output directory is required}
node_path=${2:?the pinned Node executable is required}
npm_cli=${3:?the pinned npm CLI script is required}
test ! -e "$out"
test "$("$node_path" --version)" = v22.23.3
test "$("$node_path" "$npm_cli" --version)" = 11.21.3
for tool in python3 mktemp gzip sha256sum; do command -v "$tool" >/dev/null; done
mkdir "$out"
out="$(realpath "$out")"
root="$(mktemp -d "${TMPDIR:-/tmp}/rigor-npm-corpus-work-XXXXXXXX")"
trap 'rm -rf -- "$root"' EXIT
export npm_config_cache="$root/cache" npm_config_update_notifier=false
npm_cmd=("$node_path" "$npm_cli")
mkdir "$root/package" "$root/tarballs" "$root/rebuilt"
cat > "$root/package/package.json" <<'JSON'
{"name":"rigor-archive-example","version":"1.0.0","license":"Apache-2.0","files":["index.js"]}
JSON
printf 'module.exports = "original build";\n' > "$root/package/index.js"
(cd "$root/package" && "${npm_cmd[@]}" pack --offline --ignore-scripts --pack-destination "$root/tarballs" --silent >/dev/null)
mv "$root/tarballs/rigor-archive-example-1.0.0.tgz" "$root/tarballs/local example.tgz"
cp "$root/tarballs/local example.tgz" "$out/original.tgz"
printf 'module.exports = "rebuilt package";\n' > "$root/package/index.js"
(cd "$root/package" && "${npm_cmd[@]}" pack --offline --ignore-scripts --pack-destination "$root/rebuilt" --silent >/dev/null)
cp "$root/rebuilt/rigor-archive-example-1.0.0.tgz" "$out/rebuilt.tgz"

for version in 1 2 3; do
  app="$root/consumer-$version"
  mkdir "$app"
  cat > "$app/package.json" <<'JSON'
{"name":"rigor-archive-consumer","private":true,"version":"1.0.0","dependencies":{"rigor-archive-example":"file:../tarballs/local example.tgz"}}
JSON
  (cd "$app" && "${npm_cmd[@]}" install --offline --ignore-scripts --no-audit --no-fund --package-lock-only --lockfile-version="$version" --silent >/dev/null)
  gzip -n -9 -c "$app/package-lock.json" > "$out/package-lock.v$version.json.gz"
done
gzip -n -9 -c "$root/consumer-1/package.json" > "$out/package.json.gz"
(cd "$root/consumer-1" && "${npm_cmd[@]}" shrinkwrap --offline --ignore-scripts --silent >/dev/null)
gzip -n -9 -c "$root/consumer-1/npm-shrinkwrap.json" > "$out/npm-shrinkwrap.resolved-only.json.gz"

python3 - "$out" <<'PY'
import base64
import gzip
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
original = (root / "original.tgz").read_bytes()
rebuilt = (root / "rebuilt.tgz").read_bytes()
expected = "sha512-" + base64.b64encode(hashlib.sha512(original).digest()).decode()
assert hashlib.sha512(original).digest() != hashlib.sha512(rebuilt).digest()
for filename, version in (
    ("package-lock.v1.json.gz", 1),
    ("package-lock.v2.json.gz", 2),
    ("package-lock.v3.json.gz", 3),
    ("npm-shrinkwrap.resolved-only.json.gz", 3),
):
    lock = json.loads(gzip.decompress((root / filename).read_bytes()))
    assert lock["lockfileVersion"] == version
    records = []
    if version in (1, 2):
        records.append(lock["dependencies"]["rigor-archive-example"])
    if version in (2, 3):
        records.append(lock["packages"]["node_modules/rigor-archive-example"])
    for record in records:
        assert record.get("resolved", record.get("version")) == "file:../tarballs/local example.tgz"
        assert record.get("integrity") == expected
    if filename.startswith("npm-shrinkwrap"):
        assert "version" not in records[0]
    print(f"{filename}: {len(records)} SRI entries match exact tarball SHA-512")
print("npm 11.21.3, Node 22.23.3; original and rebuilt archives have distinct SHA-512")
PY
(cd "$out" && sha256sum original.tgz rebuilt.tgz package.json.gz package-lock.v1.json.gz package-lock.v2.json.gz package-lock.v3.json.gz npm-shrinkwrap.resolved-only.json.gz > SHA256SUMS)
