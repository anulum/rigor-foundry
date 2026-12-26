<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The workflows use codecov-action 7.2.0, action-gh-release 3.1.1, harden-runner 2.24.1,
  Cosign 3.1.7 and Node.js 26.15.1, and the newest builds of the images of the fuzzing
  job, the registry test and the PyPI publisher (gh-action-pypi-publish 1.14.3).
- The container image starts from the `python:3.12-slim` build of 19 December 2026 and takes
  its Debian packages from the snapshots of 24 and 25 December 2026.
- The adapter for OSV-Scanner is tested with 2.8.1.
