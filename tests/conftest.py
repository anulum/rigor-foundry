# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — test collection boundary
"""Keep tests that need the quality environment out of the exhaustive suite.

``test_owner_mark_licences.py`` imports the REUSE library, and the tool that
``test_build_release_csaf.py`` runs needs ``jsonschema``. Only the quality lock
(``requirements/ci.txt``) installs the two. The exhaustive shards install the test
locks and do not collect these files. The quality job runs them by path after
``reuse lint`` and type-checks them with the rest of ``tests``.
"""

collect_ignore = ["test_build_release_csaf.py", "test_owner_mark_licences.py"]
