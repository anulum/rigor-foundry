<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `benchmarks/adapter_profiles.py` states the mean wall time of each adapter profile with
  its uncertainty, evaluated as in JCGM 100:2008: the number of runs, the experimental
  standard deviation, the standard uncertainty, the coverage factor from Student's t for
  95 %, the expanded uncertainty, and what the statement does not cover. The output has
  schema version 1.1 and keeps every field of 1.0.
- `--iterations` of this benchmark takes 2 to 20 runs. It refuses a single run, whose
  scatter is unknown.
