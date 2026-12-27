<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A release begins only when the hosted checks of its tagged commit have succeeded. A tag on
  a commit whose checks failed, were skipped, still run or never ran builds nothing.
- The tag `latest` of the container image stays with the newest version when a release of an
  older line follows it.
- The documentation site is replaced only by a run for the newest commit of `main`. A run
  that somebody started for a tag or another branch could publish older pages before.
- A release that somebody other than the owner tags or publishes ends with a failed run and a
  message. The jobs that publish were skipped without a word before.
