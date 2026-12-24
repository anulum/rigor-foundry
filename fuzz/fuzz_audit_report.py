# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Atheris fuzz target for AuditReport.from_dict
"""Fuzz AuditReport.from_dict for fail-closed parsing of hostile report JSON."""

from __future__ import annotations

from atheris.import_hook import instrument_imports

with instrument_imports():
    from _record_fuzz import fuzz_mapping_parser
    from seed_records import report_record

    from rigor_foundry import AuditReport

from record_loop import fuzz_records


def _consume(data: bytes) -> None:
    fuzz_mapping_parser(data, AuditReport.from_dict)


def main() -> None:
    """Run the coverage-guided fuzzing loop."""
    fuzz_records(_consume, report_record())


if __name__ == "__main__":
    main()
