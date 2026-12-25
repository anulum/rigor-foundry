<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A release is built and signed by its own workflow, `build-release.yml`, when its tag is
  pushed. The signing job has no checkout and no tool of the build. One signed SLSA
  provenance covers every file of the release and is one of its assets; the separate
  Sigstore bundle of each distribution is gone.
- The publication to PyPI takes the released files after it has checked their provenance.
  The job that holds the publishing identity no longer builds or signs anything, and it
  cannot write to the repository.
