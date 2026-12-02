# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — historical report reader tests
"""Verify retained report evidence through the real comparison command."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.audit_primitives import canonical_digest
from rigor_foundry.cli import main
from rigor_foundry.scanner import scan_repository


def test_report_diff_refuses_noncanonical_related_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse an archived report with distinct related anchors in noncanonical order."""
    repo = GitRepository.create(tmp_path / "repository")
    repo.write_text(
        "go.mod",
        "module example.org/historical-report\n"
        "require (\n"
        "    github.com/pkg/errors v0.9.1\n"
        "    github.com/stretchr/objx v0.1.0\n"
        ")\n",
    )
    repo.write_text(
        "go.sum",
        "gopkg.in/check.v1 v0.0.0-20161208181325-20d25e280405/go.mod "
        "h1:Co6ibVJAznAaIkqp8huTwlJQCZ016jof/cbN4VW5Yz0=\n",
    )
    repo.commit()
    report = scan_repository(repo.root)
    assert len(report.related_anchors) == 2
    unordered = replace(report, related_anchors=tuple(reversed(report.related_anchors)))
    unordered = replace(unordered, report_digest=canonical_digest(unordered.body()))
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    output = tmp_path / "diff.json"
    before.write_text(unordered.to_json(), encoding="utf-8")
    after.write_text(report.to_json(), encoding="utf-8")

    assert (
        main(
            [
                "report-diff",
                "--before",
                str(before),
                "--after",
                str(after),
                "--output",
                str(output),
            ]
        )
        == 2
    )
    assert "related anchors are not in canonical order" in capsys.readouterr().err
    assert not output.exists()
