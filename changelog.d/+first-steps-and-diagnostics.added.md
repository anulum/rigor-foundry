<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor doctor` (provisional) says whether the package, Git, the tracked policy, Bubblewrap and
  the declared adapters are ready, with a remedy for each that is not. It writes nothing into the
  repository.
- `rigor policy-check` (provisional) checks a draft or tracked policy and prints every fault with
  its place and a hint.
- `rigor scan-revision` (provisional) scans the exact bytes of a named commit in a checkout of its
  own, outside the repository. It also reads repositories with SHA-256 commits.
- `rigor scan-provenance` (provisional) records PyPI and SLSA attestations and named Scorecard
  checks beside an audit report. The new extra `provenance` installs what it needs.
- `rigor sbom-import` reads the SPDX 2.3 statement that BuildKit attaches to a container image
  (`--format spdx-2.3-oci`, provisional).
