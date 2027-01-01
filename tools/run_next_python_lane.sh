#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — test of the built package on the next CPython
#
# Usage: tools/run_next_python_lane.sh OUTPUT_DIR NEXT_PYTHON [PRESENT_PYTHON]
#
# Both versions get the same environment: the built package, PyYAML and the test tools, with
# the versions of requirements/test.in. cryptography is in neither, because its dependency
# cffi does not build on the next CPython. A test fails the lane only when it passes on the
# present version and not on the next one. The files are run in parts, one on each processor.
set -euo pipefail

output=${1:?usage: run_next_python_lane.sh OUTPUT_DIR NEXT_PYTHON [PRESENT_PYTHON]}
next=${2:?name the next Python}
present=${3:-python}

mkdir -- "$output"
output=$(realpath -e -- "$output")
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

grep -E '^(hatchling|hypothesis|pytest|pyyaml|syrupy|typeguard)==' requirements/test.in \
  >"$output/tools.in"
grep -E '^setuptools==' requirements/bootstrap.in >>"$output/tools.in"
mapfile -t tests < <("$present" -m tools.next_python tests)
((${#tests[@]} > 0)) || { echo "the package has no tests" >&2; exit 1; }
# nproc would answer with the number of threads that a library may start.
processors=$(env -u OMP_NUM_THREADS nproc)
parts=$(((${#tests[@]} + 7) / 8))

# A hard link into the cache of uv is a second name, and the package reads no such file.
export UV_LINK_MODE=copy

# Typeguard 4.8.0 still uses a name of tempfile that the next CPython calls deprecated.
ignored="ignore:'tempfile._TemporaryFileWrapper' is deprecated:DeprecationWarning"

test_part() {
  local folder=$1 part=$2 status=0
  PATH="$folder/environment/bin:$PATH" PYTHONPATH="$PWD" "$folder/environment/bin/python" \
    -m pytest -p no:cacheprovider -W "$ignored" --continue-on-collection-errors --quiet --tb=line \
    --junitxml "$folder/tests-$part.xml" "${@:3}" >"$folder/tests-$part.log" 2>&1 || status=$?
  echo "$status" >"$folder/status-$part"
}

run() {
  local name=$1 python=$2 folder="$output/$1" installed runtime part one status
  local -a chosen
  mkdir -- "$folder"
  installed=$("$python" -I -c '
import sys

print("{0.base_prefix}/bin/python{1.major}.{1.minor}".format(sys, sys.version_info))
')
  uv venv --no-python-downloads --python "$installed" "$folder/environment"
  runtime="$folder/environment/bin/python"
  uv pip compile "$output/tools.in" --python "$runtime" --only-binary :all: \
    --no-binary pyyaml --no-build-isolation-package pyyaml --generate-hashes --no-header \
    --quiet --output-file "$folder/resolved.txt"
  uv pip install --python "$runtime" --require-hashes --only-binary :all: \
    --no-binary pyyaml --no-build-isolation-package pyyaml \
    --requirement "$folder/resolved.txt"
  uv pip install --python "$runtime" --no-deps --no-build-isolation .
  for ((part = 0; part < parts; part++)); do
    chosen=()
    for ((one = part; one < ${#tests[@]}; one += parts)); do chosen+=("${tests[one]}"); done
    while (($(jobs -pr | wc -l) >= processors)); do wait -n || true; done
    test_part "$folder" "$part" "${chosen[@]}" &
  done
  wait
  for ((part = 0; part < parts; part++)); do
    status=$(<"$folder/status-$part")
    # 0 and 1 are the ends of a complete run: every test passed, or some did not.
    ((status <= 1)) || { tail -n 40 "$folder/tests-$part.log" >&2; exit "$status"; }
  done
  echo "$name: $("$runtime" --version) ran $parts parts"
}

run present "$present"
run next "$next"
"$present" -m tools.next_python compare "$output/present" "$output/next"
