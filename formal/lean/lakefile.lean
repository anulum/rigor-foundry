-- SPDX-License-Identifier: Apache-2.0
-- Apache License 2.0; see LICENSE.
-- © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
-- © Code 2020–2026 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- RigorFoundry — Lake package for the Lean proofs
import Lake
open Lake DSL

package rigor_formal

@[default_target]
lean_lib RigorFormal

lean_exe conformance where
  root := `Main
