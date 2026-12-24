#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — build every fuzz target; ClusterFuzzLite calls this in its image

set -euo pipefail

for target in fuzz/fuzz_*.py; do
  compile_python_fuzzer "$target" --paths=src
done
export PYTHONPATH=src
python3 fuzz/write_seed_corpora.py "$OUT"
# A target that does not reach its parser would run for half an hour without a finding.
python3 -m tools.run_fuzz_targets --packaged "$OUT" --seconds 5
