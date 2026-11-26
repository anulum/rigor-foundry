#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — regenerate the PEP 751 pylock.toml fixtures with pinned writers
# Usage: generate-pylock.sh EMPTY_OUTPUT_DIRECTORY PYLOCK_TOOLS_DIRECTORY PIPENV_TOOLS_DIRECTORY (each tools directory
# holds <tool>-<version>/venv for its pinned releases; needs uv and network access to pypi.org). Every writer locks the
# same requirements: six and idna from PyPI by exact version, attrs as a direct wheel URL, and a local directory
# project. pip 25.1 and 26.3 (`pip lock`), uv 0.13.10 (`uv pip compile --format pylock.toml`, and `uv export` from a
# uv project), PDM 2.29.7 (`pdm export -f pylock`) and Pipenv 2026.12.1 (`pipenv pylock --generate`) each write one
# pylock.toml with their own caches.
set -euo pipefail
R="${1:?usage: generate-pylock.sh EMPTY_OUTPUT_DIRECTORY PYLOCK_TOOLS PIPENV_TOOLS}"
T="${2:?usage: generate-pylock.sh EMPTY_OUTPUT_DIRECTORY PYLOCK_TOOLS PIPENV_TOOLS}"
VT="${3:?usage: generate-pylock.sh EMPTY_OUTPUT_DIRECTORY PYLOCK_TOOLS PIPENV_TOOLS}"
mkdir -p "$R"
if [ -n "$(ls -A "$R")" ]; then echo "refusing: $R is not empty" >&2; exit 2; fi
cd "$R"
PYTHON=$(uv python find 3.13 < /dev/null)
ATTRS_URL=https://files.pythonhosted.org/packages/f2/bc/d817287d1aa01878af07c19505fafd1165cd6a119e9d0821ca1d1c20312d/attrs-22.1.0-py2.py3-none-any.whl
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1

# A local directory project every writer locks by path.
localpkg() {
  local dir=$1
  mkdir -p "$dir/localpkg/localpkg"
  cat > "$dir/localpkg/pyproject.toml" <<'TOML'
[build-system]
requires = ["flit_core==3.12.0"]
build-backend = "flit_core.buildapi"

[project]
name = "localpkg"
version = "0.1.0"
description = "Local fixture project"
TOML
  printf '"""Local fixture project."""\n' > "$dir/localpkg/localpkg/__init__.py"
}

requirements() {
  printf 'six==1.16.0\nidna==3.4\nattrs @ %s\n./localpkg\n' "$ATTRS_URL"
}

# pip: `pip lock` from a requirements file, with its own cache.
for release in 25.1 26.3; do
  d="$R/pip-$release"; mkdir -p "$d"; localpkg "$d"; requirements > "$d/requirements.txt"
  (cd "$d" && PIP_CACHE_DIR="$R/state-pip-$release" "$T/pip-$release/venv/bin/pip" lock -r requirements.txt \
    -o pylock.toml < /dev/null > "$R/pip-$release.log" 2>&1) || { tail -20 "$R/pip-$release.log"; exit 1; }
done

# uv: `uv pip compile` from the same requirements, and `uv export` from a uv project with the same dependencies.
d="$R/uv-0.13.10-compile"; mkdir -p "$d"; localpkg "$d"; requirements > "$d/requirements.in"
(cd "$d" && UV_CACHE_DIR="$R/state-uv" UV_PYTHON="$PYTHON" "$T/uv-0.13.10/venv/bin/uv" pip compile requirements.in \
  --format pylock.toml -o pylock.toml --no-header < /dev/null > "$R/uv-compile.log" 2>&1) || { tail -20 "$R/uv-compile.log"; exit 1; }
d="$R/uv-0.13.10-export"; mkdir -p "$d"; localpkg "$d"
cat > "$d/pyproject.toml" <<TOML
[project]
name = "rigor-pylock-fixture"
version = "1.0.0"
requires-python = ">=3.13"
dependencies = ["six==1.16.0", "idna==3.4", "attrs @ $ATTRS_URL", "localpkg"]

[tool.uv]
package = false

[tool.uv.sources]
localpkg = { path = "localpkg" }
TOML
(cd "$d" && UV_CACHE_DIR="$R/state-uv" UV_PYTHON="$PYTHON" "$T/uv-0.13.10/venv/bin/uv" lock < /dev/null > "$R/uv-export.log" 2>&1 \
  && UV_CACHE_DIR="$R/state-uv" UV_PYTHON="$PYTHON" "$T/uv-0.13.10/venv/bin/uv" export --format pylock.toml \
  -o pylock.toml --no-header < /dev/null >> "$R/uv-export.log" 2>&1) || { tail -20 "$R/uv-export.log"; exit 1; }

# PDM: a PDM project locked, then exported.
d="$R/pdm-2.29.7"; mkdir -p "$d"; localpkg "$d"
cat > "$d/pyproject.toml" <<TOML
[project]
name = "rigor-pylock-fixture"
version = "1.0.0"
requires-python = ">=3.13"
dependencies = ["six==1.16.0", "idna==3.4", "attrs @ $ATTRS_URL", "localpkg @ file:///\${PROJECT_ROOT}/localpkg"]

[tool.pdm]
distribution = false
TOML
(cd "$d" && PDM_CACHE_DIR="$R/state-pdm/cache" PDM_CONFIG_FILE="$R/state-pdm/config.toml" PDM_HOME="$R/state-pdm/home" \
  PDM_PYTHON="$PYTHON" PDM_NON_INTERACTIVE=1 PDM_CHECK_UPDATE=false "$T/pdm-2.29.7/venv/bin/pdm" lock < /dev/null \
  > "$R/pdm.log" 2>&1 \
  && PDM_CACHE_DIR="$R/state-pdm/cache" PDM_CONFIG_FILE="$R/state-pdm/config.toml" PDM_HOME="$R/state-pdm/home" \
  PDM_PYTHON="$PYTHON" PDM_NON_INTERACTIVE=1 PDM_CHECK_UPDATE=false "$T/pdm-2.29.7/venv/bin/pdm" export -f pylock \
  -o pylock.toml < /dev/null >> "$R/pdm.log" 2>&1) || { tail -20 "$R/pdm.log"; exit 1; }

# Pipenv: Pipfile.lock first, then `pipenv pylock --generate` from it.
d="$R/pipenv-2026.12.1"; mkdir -p "$d"; localpkg "$d"
cat > "$d/Pipfile" <<TOML
[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[packages]
six = "==1.16.0"
idna = "==3.4"
attrs = {file = "$ATTRS_URL"}
localpkg = {path = "./localpkg"}

[requires]
python_version = "3.13"
TOML
s="$R/state-pipenv"
(cd "$d" && env -u PIPENV_VENV_IN_PROJECT PIPENV_CACHE_DIR="$s/cache" PIP_CACHE_DIR="$s/pip-cache" WORKON_HOME="$s/venvs" \
  XDG_CACHE_HOME="$s/xdg" PIPENV_IGNORE_VIRTUALENVS=1 PIPENV_YES=1 PIPENV_NOSPIN=1 \
  "$VT/pipenv-2026.12.1/venv/bin/pipenv" lock --python "$PYTHON" < /dev/null > "$R/pipenv.log" 2>&1 \
  && env -u PIPENV_VENV_IN_PROJECT PIPENV_CACHE_DIR="$s/cache" PIP_CACHE_DIR="$s/pip-cache" WORKON_HOME="$s/venvs" \
  XDG_CACHE_HOME="$s/xdg" PIPENV_IGNORE_VIRTUALENVS=1 PIPENV_YES=1 PIPENV_NOSPIN=1 \
  "$VT/pipenv-2026.12.1/venv/bin/pipenv" pylock --generate -o pylock.toml < /dev/null >> "$R/pipenv.log" 2>&1) \
  || { tail -20 "$R/pipenv.log"; exit 1; }

for f in "$R"/*/pylock.toml; do echo "== ${f#"$R"/} ($(sha256sum "$f" | cut -c1-12))"; head -12 "$f"; done
