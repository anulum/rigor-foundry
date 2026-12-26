<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The repository policy scan of the Security workflow runs the Semgrep of the audited lock
  instead of the official image, whose packages had 23 published advisories that no audit
  here reads. The scan has no network, a read-only file system and no privileges, and it
  refuses to start when it finds a network or a workspace that it can write to.
- `SECURITY.md` says what the waiver manifest may hold: short waivers for development
  packages of the extension's npm lock. It said that the manifest is empty.
