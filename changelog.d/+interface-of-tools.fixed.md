<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- Row C08 of `rigor tier0-audit` asks for a check of the public interface only where others can
  install it: a Python package, and a crate with a library that Cargo may publish. Python tools
  that no package holds and crates with `publish = false` were a gap before. Beside a package, the
  result names them in `out_of_scope_languages` with the reason.
