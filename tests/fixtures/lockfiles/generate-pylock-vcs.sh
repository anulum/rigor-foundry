#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — regenerate the PEP 751 pylock.toml VCS and local-path fixtures with pinned writers
# Usage: generate-pylock-vcs.sh EMPTY_OUTPUT_DIRECTORY PYLOCK_TOOLS_DIRECTORY PIPENV_TOOLS_DIRECTORY (as
# generate-pylock.sh; needs uv, git and network access to pypi.org). Every writer locks the same three packages: gitlib
# from a loopback Git daemon at its main branch, the toml wheel and the idna sdist as local files, each checked against
# the sha256 PyPI publishes. pip 25.1 and 26.3, uv 0.13.10 (compile and export), PDM 2.29.7 and Pipenv 2026.12.1 each
# write one pylock.toml with their own caches; a writer that refuses an input records its exit status and message.
# pip and PDM write the output directory into their file, and GENERATED_BY.txt names it. So use a directory that says
# nothing about the machine; the stored files come from /srv/pylock/run1, made inside a mount namespace.
set -euo pipefail
R="${1:?usage: generate-pylock-vcs.sh EMPTY_OUTPUT_DIRECTORY PYLOCK_TOOLS PIPENV_TOOLS}"
T="${2:?usage: generate-pylock-vcs.sh EMPTY_OUTPUT_DIRECTORY PYLOCK_TOOLS PIPENV_TOOLS}"
VT="${3:?usage: generate-pylock-vcs.sh EMPTY_OUTPUT_DIRECTORY PYLOCK_TOOLS PIPENV_TOOLS}"
mkdir -p "$R"
if [ -n "$(ls -A "$R")" ]; then echo "refusing: $R is not empty" >&2; exit 2; fi
cd "$R"
PYTHON=$(uv python find 3.13 < /dev/null)
PORT=19451
GIT_URL="git://127.0.0.1:$PORT/gitlib.git"
TOML_WHEEL=toml-0.10.2-py2.py3-none-any.whl
IDNA_SDIST=idna-3.4.tar.gz
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1
export GIT_AUTHOR_NAME=fixture GIT_AUTHOR_EMAIL=fixture@example.invalid GIT_COMMITTER_NAME=fixture
export GIT_COMMITTER_EMAIL=fixture@example.invalid GIT_AUTHOR_DATE=2026-11-26T00:00:00Z
export GIT_COMMITTER_DATE=2026-11-26T00:00:00Z

# PyPI's own files, each checked against the sha256 PyPI publishes for it.
fetch() {
  local name=$1 version=$2 filename=$3 out=$4 meta url digest
  meta=$(curl -sS "https://pypi.org/pypi/$name/$version/json")
  read -r url digest < <(python3 -I -c "
import json, sys
[f] = [f for f in json.loads(sys.argv[1])['urls'] if f['filename'] == sys.argv[2]]
print(f['url'], f['digests']['sha256'])" "$meta" "$filename")
  curl -sS -L -o "$out/$filename" "$url"
  printf '%s  %s\n' "$digest" "$out/$filename" | sha256sum --check --strict >&2
}
mkdir -p files
fetch toml 0.10.2 "$TOML_WHEEL" files
fetch idna 3.4 "$IDNA_SDIST" files

# A Git package served by a loopback daemon, built by its setup.py.
mkdir -p git-src/gitlib/gitlib
printf 'from setuptools import setup\n\nsetup(name="gitlib", version="0.1.0", packages=["gitlib"])\n' \
  > git-src/gitlib/setup.py
printf '' > git-src/gitlib/gitlib/__init__.py
git -C git-src/gitlib init -q -b main
git -C git-src/gitlib add -A
git -C git-src/gitlib commit -q -m fixture
git clone -q --bare git-src/gitlib git/gitlib.git
touch git/gitlib.git/git-daemon-export-ok
git daemon --reuseaddr --base-path="$R/git" --listen=127.0.0.1 --port=$PORT --export-all "$R/git" &
DAEMON=$!
trap 'kill "$DAEMON" 2>/dev/null || true' EXIT
sleep 2
git ls-remote "$GIT_URL" > "$R/git-ls-remote.txt"

# One writer case: its directory with the two local files, then its command; the verdict keeps the exit status.
setup_case() {
  local d=$1
  mkdir -p "$d/vendor"
  cp "files/$TOML_WHEEL" "files/$IDNA_SDIST" "$d/vendor/"
}
verdict() {
  local d=$1 status=$2 log=$3
  printf '%s\nexit status: %s\n%s\n' "$4" "$status" "$(tail -5 "$log" | sed "s|$R|<output>|g")" > "$d/verdict.txt"
}
requirements() {
  printf 'gitlib @ git+%s@main\n./vendor/%s\n./vendor/%s\n' "$GIT_URL" "$TOML_WHEEL" "$IDNA_SDIST"
}

for release in 25.1 26.3; do
  d="$R/pip-$release-vcs"; setup_case "$d"; requirements > "$d/requirements.txt"
  status=0
  (cd "$d" && PIP_CACHE_DIR="$R/state-pip-$release" "$T/pip-$release/venv/bin/pip" lock -r requirements.txt \
    -o pylock.toml < /dev/null > "$R/pip-$release.log" 2>&1) || status=$?
  verdict "$d" "$status" "$R/pip-$release.log" "pip $release lock -r requirements.txt"
done

d="$R/uv-0.13.10-compile-vcs"; setup_case "$d"; requirements > "$d/requirements.in"
status=0
(cd "$d" && UV_CACHE_DIR="$R/state-uv" UV_PYTHON="$PYTHON" "$T/uv-0.13.10/venv/bin/uv" pip compile requirements.in \
  --format pylock.toml -o pylock.toml --no-header < /dev/null > "$R/uv-compile.log" 2>&1) || status=$?
verdict "$d" "$status" "$R/uv-compile.log" "uv 0.13.10 pip compile --format pylock.toml"

d="$R/uv-0.13.10-export-vcs"; setup_case "$d"
cat > "$d/pyproject.toml" <<TOML
[project]
name = "rigor-pylock-vcs-fixture"
version = "1.0.0"
requires-python = ">=3.13"
dependencies = ["gitlib", "toml", "idna"]

[tool.uv]
package = false

[tool.uv.sources]
gitlib = { git = "$GIT_URL", branch = "main" }
toml = { path = "vendor/$TOML_WHEEL" }
idna = { path = "vendor/$IDNA_SDIST" }
TOML
status=0
(cd "$d" && UV_CACHE_DIR="$R/state-uv" UV_PYTHON="$PYTHON" "$T/uv-0.13.10/venv/bin/uv" lock < /dev/null > "$R/uv-export.log" 2>&1 \
  && UV_CACHE_DIR="$R/state-uv" UV_PYTHON="$PYTHON" "$T/uv-0.13.10/venv/bin/uv" export --format pylock.toml \
  -o pylock.toml --no-header < /dev/null >> "$R/uv-export.log" 2>&1) || status=$?
verdict "$d" "$status" "$R/uv-export.log" "uv 0.13.10 lock, then export --format pylock.toml"

d="$R/pdm-2.29.7-vcs"; setup_case "$d"
cat > "$d/pyproject.toml" <<TOML
[project]
name = "rigor-pylock-vcs-fixture"
version = "1.0.0"
requires-python = ">=3.13"
dependencies = [
    "gitlib @ git+$GIT_URL@main",
    "toml @ file:///\${PROJECT_ROOT}/vendor/$TOML_WHEEL",
    "idna @ file:///\${PROJECT_ROOT}/vendor/$IDNA_SDIST",
]

[tool.pdm]
distribution = false
TOML
status=0
(cd "$d" && PDM_CACHE_DIR="$R/state-pdm/cache" PDM_CONFIG_FILE="$R/state-pdm/config.toml" PDM_HOME="$R/state-pdm/home" \
  PDM_PYTHON="$PYTHON" PDM_NON_INTERACTIVE=1 PDM_CHECK_UPDATE=false "$T/pdm-2.29.7/venv/bin/pdm" lock < /dev/null \
  > "$R/pdm.log" 2>&1 \
  && PDM_CACHE_DIR="$R/state-pdm/cache" PDM_CONFIG_FILE="$R/state-pdm/config.toml" PDM_HOME="$R/state-pdm/home" \
  PDM_PYTHON="$PYTHON" PDM_NON_INTERACTIVE=1 PDM_CHECK_UPDATE=false "$T/pdm-2.29.7/venv/bin/pdm" export -f pylock \
  -o pylock.toml < /dev/null >> "$R/pdm.log" 2>&1) || status=$?
verdict "$d" "$status" "$R/pdm.log" "pdm 2.29.7 lock, then export -f pylock"

d="$R/pipenv-2026.12.1-vcs"; setup_case "$d"
cat > "$d/Pipfile" <<TOML
[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[packages]
gitlib = {git = "$GIT_URL", ref = "main"}
toml = {path = "./vendor/$TOML_WHEEL"}
idna = {path = "./vendor/$IDNA_SDIST"}

[requires]
python_version = "3.13"
TOML
s="$R/state-pipenv"
status=0
(cd "$d" && env -u PIPENV_VENV_IN_PROJECT PIPENV_CACHE_DIR="$s/cache" PIP_CACHE_DIR="$s/pip-cache" WORKON_HOME="$s/venvs" \
  XDG_CACHE_HOME="$s/xdg" PIPENV_IGNORE_VIRTUALENVS=1 PIPENV_YES=1 PIPENV_NOSPIN=1 \
  "$VT/pipenv-2026.12.1/venv/bin/pipenv" lock --python "$PYTHON" < /dev/null > "$R/pipenv.log" 2>&1 \
  && env -u PIPENV_VENV_IN_PROJECT PIPENV_CACHE_DIR="$s/cache" PIP_CACHE_DIR="$s/pip-cache" WORKON_HOME="$s/venvs" \
  XDG_CACHE_HOME="$s/xdg" PIPENV_IGNORE_VIRTUALENVS=1 PIPENV_YES=1 PIPENV_NOSPIN=1 \
  "$VT/pipenv-2026.12.1/venv/bin/pipenv" pylock --generate -o pylock.toml < /dev/null >> "$R/pipenv.log" 2>&1) || status=$?
verdict "$d" "$status" "$R/pipenv.log" "pipenv 2026.12.1 lock, then pylock --generate"

for d in "$R"/*-vcs; do
  echo "== ${d#"$R"/}: $(sed -n 2p "$d/verdict.txt")"
  if [ -f "$d/pylock.toml" ]; then grep -n -E 'vcs|commit-id|path|archive|wheels|sdist|^\[\[packages' "$d/pylock.toml" | head -20; fi
done
