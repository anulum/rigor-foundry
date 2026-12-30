<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A weekly workflow asks the repository of every locked package for its advisories, because some
  stand in no database that an audit reads. `tools/upstream_advisories.toml` holds those that do
  not matter here, each with its reason. `docs/security.md` describes the check.
