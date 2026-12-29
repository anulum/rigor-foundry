<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A misspelt scope domain in a repository profile no longer leaves out the rules of the domain
  that was meant. `standards-audit`, `profile-lock` and the export of a release refuse a
  scope domain that no entry of the registry has, and one that is named twice. They also
  refuse a repository name or a domain that is blank, padded with spaces or not printable.
