#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — test of the built package with other dependency versions
#
# Usage: tools/run_compatibility_lane.sh RESOLUTION OUTPUT_DIR [PYTHON]
#
# The locks hold one version of each dependency, while pyproject.toml allows a range. uv
# resolves the package with all extras anew: "lowest-direct" takes the lowest version that
# the package declares, "highest" the newest that exists today. The test tools keep the
# versions of requirements/test.in. The tests that reach a dependency then run against the
# installed wheel, not against src.
set -euo pipefail

resolution=${1:?usage: run_compatibility_lane.sh RESOLUTION OUTPUT_DIR [PYTHON]}
output=${2:?name a new output directory}
python=${3:-python}

mkdir -- "$output"
output=$(realpath -e -- "$output")
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

# uv makes no environment from the Python of another one, so it gets the installation that
# an activated environment stands on.
installed=$("$python" -I -c '
import sys

print("{0.base_prefix}/bin/python{1.major}.{1.minor}".format(sys, sys.version_info))
')
uv venv --no-python-downloads --python "$installed" "$output/environment"
runtime="$output/environment/bin/python"

# A tool that the package itself depends on is left to the resolution.
"$runtime" -I - <<'PY' >"$output/tools.in"
import re
import tomllib
from pathlib import Path


def name(requirement: str) -> str:
    return re.sub(r"[-_.]+", "-", re.split(r"[^\w.-]", requirement, maxsplit=1)[0]).lower()


project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]
declared = [*project["dependencies"], *sum(project["optional-dependencies"].values(), [])]
own = {name(requirement) for requirement in declared}
lines = Path("requirements/test.in").read_text(encoding="utf-8").splitlines()
print("\n".join(line for line in lines if line and line[0] != "#" and name(line) not in own))
PY

uv pip compile pyproject.toml "$output/tools.in" --all-extras --resolution "$resolution" \
  --python "$runtime" --only-binary :all: --generate-hashes --no-header --quiet \
  --output-file "$output/resolved.txt"
uv pip install --python "$runtime" --require-hashes --only-binary :all: \
  --requirement "$output/resolved.txt"
uv pip install --python "$runtime" --no-deps --no-build-isolation .
uv pip check --python "$runtime"

mapfile -t tests < <("$runtime" -m tools.dependent_tests)
((${#tests[@]} > 0)) || { echo "no test reaches a dependency" >&2; exit 1; }
PYTHONPATH="$PWD" "$runtime" -c '
import sys
from pathlib import Path

import rigor_foundry

if not Path(rigor_foundry.__file__).is_relative_to(sys.prefix):
    raise SystemExit(f"the tests would read {rigor_foundry.__file__}")
'
PYTHONPATH="$PWD" "$runtime" -m pytest -p no:cacheprovider \
  --junitxml "$output/tests.xml" "${tests[@]}"
