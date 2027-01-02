# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — test collection boundary
"""Keep tests that need another environment out of the exhaustive suite.

``test_owner_mark_licences.py`` imports the REUSE library, and the tool that
``test_build_release_csaf.py`` runs needs ``jsonschema``. Only the quality lock
(``requirements/ci.txt``) installs the two. ``test_lean_mutation_gate.py`` asks Lean, which
only the workflow ``formal.yml`` installs. ``test_native_hosted_evidence.py`` reads what the
Windows jobs of the same run have uploaded. The exhaustive shards install the test locks and do
not collect these files. The quality job runs the first two by path after ``reuse lint``, the
workflow for the proofs runs the third, the job ``native-quality`` runs the fourth, and the
quality job type-checks all of ``tests``.
"""

collect_ignore = [
    "test_build_release_csaf.py",
    "test_lean_mutation_gate.py",
    "test_native_hosted_evidence.py",
    "test_owner_mark_licences.py",
]
