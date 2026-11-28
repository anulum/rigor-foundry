# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — rendered output and exact data round trips
"""Exercise display encoders through real repository and CLI output boundaries."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path
from urllib.parse import unquote

import pytest
from lockfile_repository_support import GO_MOD, GO_SUM, fixture_text
from repository_audit_git_repository import GitRepository

from rigor_foundry.candidate_anchor import canonical_related, related_anchor_errors
from rigor_foundry.cli import main, report_markdown
from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.lockfile_model import refusal_detail
from rigor_foundry.models import AuditReport
from rigor_foundry.render_output import display_text, json_document, markdown_code_span
from rigor_foundry.sarif import report_sarif
from rigor_foundry.scanner import scan_repository

_DISPLAY_SAMPLE = "café%" + chr(0x1B) + chr(0x9B) + chr(0x202E)
_ENCODED_CONTROL = f"%{0xC2:02X}%9B"
_ENCODED_DIRECTIONAL_MARK = f"%{0xE2:02X}%80%AE"
_ENCODED_SAMPLE = f"café%25%1B{_ENCODED_CONTROL}{_ENCODED_DIRECTIONAL_MARK}"


def test_display_and_refusal_preserve_exact_percent_encoded_values() -> None:
    """Encode reserved detail delimiters while preserving ordinary Unicode and spaces."""
    assert display_text(_DISPLAY_SAMPLE) == _ENCODED_SAMPLE
    assert unquote(_ENCODED_SAMPLE) == _DISPLAY_SAMPLE
    assert refusal_detail("path", ("a; b,=" + _DISPLAY_SAMPLE,)) == (
        "path=a%3B%20b%2C%3D" + _ENCODED_SAMPLE
    )


def test_display_json_preserves_values_and_printable_document_bytes() -> None:
    """Use reversible JSON escapes without changing the document's formatting."""
    for plain in ({"path": "src/example.py"}, {"path": "café/example.py"}):
        assert json_document(plain, indent=2, sort_keys=True) == json.dumps(
            plain, ensure_ascii=False, indent=2, sort_keys=True
        )
    unassigned = chr(0x10FFFF)
    value = {"fields" + chr(0x9B): [_DISPLAY_SAMPLE, unassigned]}
    rendered = json_document(value, indent=2, sort_keys=True)
    assert json.loads(rendered) == value
    assert "\\u001b" in rendered and "\\u009b" in rendered and "\\u202e" in rendered
    assert "\\udbff\\udfff" in rendered
    assert rendered.count("\n") == json.dumps(value, indent=2).count("\n")


def test_display_json_escapes_del_in_an_ascii_document() -> None:
    """Preserve the value and escape DEL even when all characters are ASCII."""
    value = {"path": "x\x7fy"}
    rendered = json_document(value)
    assert rendered == '{"path": "x\\u007fy"}'
    assert json.loads(rendered) == value


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ordinary", "`ordinary`"),
        ("name``|suffix", "```name``|suffix```"),
        ("`prefix", "`` `prefix ``"),
        ("suffix`", "`` suffix` ``"),
        (" name ", "`  name  `"),
        ("  ", "`  `"),
        (" a", "` a`"),
    ],
)
def test_markdown_code_span_preserves_literal_punctuation(text: str, expected: str) -> None:
    """Fence literal backticks without consuming intentional padding or pipe characters."""
    assert markdown_code_span(text) == expected


def test_real_lockfile_output_keeps_raw_keys_in_json_and_encoded_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exercise the lockfile command on tracked names with printable and control characters."""
    repository = GitRepository.create(tmp_path / "repo")
    path = "cache%`" + chr(0x9B) + "/package-lock.json"
    key = "node_modules/" + _DISPLAY_SAMPLE
    repository.write_text(
        path,
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    key: {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/example/-/example-1.0.0.tgz",
                    },
                },
            },
            indent=2,
        ),
    )
    repository.commit()
    args = ["lockfile-integrity", "--root", str(repository.root)]
    assert main(args) == 0
    displayed = capsys.readouterr().out
    assert f"cache%25`{_ENCODED_CONTROL}/package-lock.json:" in displayed
    assert "node_modules/" + _ENCODED_SAMPLE in displayed
    assert chr(0x1B) not in displayed and chr(0x9B) not in displayed
    assert main([*args, "--json"]) == 0
    [entry] = json.loads(capsys.readouterr().out)["files"]
    assert entry["path"] == path
    assert entry["entries"][0]["key"] == key


def test_related_report_paths_keep_exact_anchors_across_renderings(tmp_path: Path) -> None:
    """Verify exact Git evidence while displaying related paths safely in Markdown and SARIF."""
    repository = GitRepository.create(tmp_path / "repo")
    directory = "scope%`" + chr(0x202E)
    displayed_directory = f"scope%25`{_ENCODED_DIRECTIONAL_MARK}"
    if os.name != "nt":
        directory += "|\n"
        displayed_directory += "|%0A"
    retained_sums = [
        line
        for line in fixture_text(GO_SUM).splitlines(keepends=True)
        if not line.startswith("golang.org/x/text ")
    ]
    repository.write_text(f"{directory}/go.sum", "".join(retained_sums))
    related_path = f"{directory}/go.mod"
    repository.write_text(related_path, fixture_text(GO_MOD))
    repository.commit()
    report = scan_repository(repository.root)
    [related] = report.related_anchors
    assert related.anchor.path == related_path
    displayed_path = f"{displayed_directory}/go.mod:"
    assert f"``{displayed_path}" in report_markdown(report)
    original = report.to_json()
    assert chr(0x202E) not in original
    restored = AuditReport.from_dict(json.loads(original))
    assert restored.report_digest == report.report_digest
    assert restored.related_anchors == report.related_anchors
    assert (
        related_anchor_errors(load_git_inventory(repository.root), restored.related_anchors) == ()
    )
    exported = json.loads(report_sarif(report))
    [result] = [item for item in exported["runs"][0]["results"] if "relatedLocations" in item]
    assert result["properties"]["rigorFoundry/relatedAnchors"][0]["path"] == related_path
    assert displayed_path in result["relatedLocations"][0]["message"]["text"]
    later_end = replace(
        related, anchor=replace(related.anchor, line_end=related.anchor.line_end + 1)
    )
    with pytest.raises(ValueError, match="repeat one candidate, role, path and start line"):
        canonical_related((related, later_end))


def test_cli_stderr_displays_unrecognised_arguments_without_controls(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Preserve argparse's exit contract while encoding the argument in the diagnostic."""
    with pytest.raises(SystemExit) as caught:
        main(["scan", "--root", ".", "--unknown-" + _DISPLAY_SAMPLE])
    assert caught.value.code == 2
    assert "--unknown-" + _ENCODED_SAMPLE in capsys.readouterr().err
