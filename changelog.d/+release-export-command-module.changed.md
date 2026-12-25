<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The command of `rigor release-export` is registered from its own command module.
  `rigor_foundry.release_export.add_release_export_command` is now
  `rigor_foundry.release_export_cli.add_release_export_command`; the command, its options
  and its output stay as they are.
