# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — cross-language responsibility scanner tests
"""Verify size candidates and exact responsibility-registry drift."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.candidate_anchor import RepositoryTreeAnchor
from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.godfiles import scan_godfiles, scan_size_registries
from rigor_foundry.models import AuditPolicy
from rigor_foundry.scanner import scan_repository
from tools._repository import ROOT
from tools.check_registers import size_findings


def _rules(repository: GitRepository, policy_path: Path) -> set[str]:
    """Return GodFile rule identifiers for the repository's current worktree."""
    return {
        item.rule_id
        for item in scan_godfiles(
            load_git_inventory(repository.root),
            AuditPolicy.from_path(policy_path),
        )
    }


def test_large_owner_is_candidate_not_automatic_godfile_verdict(tmp_path: Path) -> None:
    """Line threshold opens a responsibility review with structural metrics."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text(
        "src/pkg/owner.py",
        "import json\nfrom pathlib import Path\n\n"
        "def control_value(value: int) -> int:\n"
        "    adjusted = value + 1\n    return adjusted\n",
    )
    policy_path = repository.write_policy(source_threshold=4)
    repository.commit()
    candidates = scan_godfiles(
        load_git_inventory(repository.root),
        AuditPolicy.from_path(policy_path),
    )
    large = next(item for item in candidates if item.rule_id == "GF001-large-responsibility-owner")
    assert large.path == "src/pkg/owner.py"
    assert "lines=6" in large.evidence
    assert "definitions=1" in large.evidence
    assert "import_fanout=2" in large.evidence
    assert "not itself a GodFile verdict" in large.rationale


def test_repository_large_owner_decisions_cover_every_current_candidate() -> None:
    """Every current large owner has one complete, line-current responsibility decision."""
    registry = json.loads((ROOT / "module-size-decisions.json").read_text(encoding="utf-8"))
    registered_sequence = [row["path"] for row in registry["files"]]
    assert registered_sequence == sorted(set(registered_sequence))
    assert size_findings() == []


def test_size_registry_reports_missing_invalid_incomplete_and_drift(tmp_path: Path) -> None:
    """Every registry failure mode is bound to real tracked content."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("src/pkg/owner.py", "VALUE = 1\nVALUE_2 = 2\n")
    registry_path = "tools/module_size_policy.json"
    complete_row = {
        "path": "src/pkg/owner.py",
        "lines": 2,
        "responsibility": "one constant owner",
        "dependency_boundary": "no dependencies",
        "reassess_when": "a second lifecycle appears",
    }
    repository.write_text(registry_path, json.dumps({"files": [complete_row]}))
    policy_path = repository.write_policy(registries=[registry_path])
    repository.commit()
    assert "GF005-size-decision-drift" not in _rules(repository, policy_path)

    repository.write_text(registry_path, json.dumps({"files": [{**complete_row, "lines": 3}]}))
    assert "GF005-size-decision-drift" in _rules(repository, policy_path)

    incomplete = {key: value for key, value in complete_row.items() if key != "responsibility"}
    repository.write_text(registry_path, json.dumps({"files": [incomplete]}))
    assert "GF004-incomplete-size-decision" in _rules(repository, policy_path)

    repository.write_text(registry_path, "{not json")
    assert "GF003-invalid-size-registry" in _rules(repository, policy_path)

    missing_policy = repository.write_policy(registries=["tools/absent.json"])
    assert "GF002-missing-size-registry" in _rules(repository, missing_policy)


@pytest.mark.parametrize(
    ("field", "value", "symbol"),
    [
        ("lines", "900", "src/pkg/owner.py"),
        ("lines", True, "src/pkg/owner.py"),
        ("lines", None, "src/pkg/owner.py"),
        ("path", 7, "row-0"),
        ("path", " ", "row-0"),
        ("responsibility", 7, "src/pkg/owner.py"),
        ("reassess_when", "", "src/pkg/owner.py"),
    ],
)
def test_a_size_decision_with_a_value_of_another_type_is_not_accepted(
    field: str, value: object, symbol: str, tmp_path: Path
) -> None:
    """A count in quotes agrees with no file, so the entry cannot pass without a finding."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("src/pkg/owner.py", "VALUE = 1\n")
    row = {
        "path": "src/pkg/owner.py",
        "lines": 1,
        "responsibility": "one constant owner",
        "dependency_boundary": "no dependencies",
        "reassess_when": "a second lifecycle appears",
        field: value,
    }
    repository.write_text("sizes.json", json.dumps({"files": [row]}))
    policy = AuditPolicy.from_path(repository.write_policy(registries=["sizes.json"]))
    repository.commit()
    (found,) = scan_size_registries(load_git_inventory(repository.root), policy)
    assert found.rule_id == "GF004-incomplete-size-decision"
    assert (found.evidence, found.symbol) == (f"missing_or_invalid={field}", symbol)


def test_non_code_and_below_threshold_files_do_not_open_size_review(tmp_path: Path) -> None:
    """Only configured code owners above the exact threshold become candidates."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("README.md", "one\ntwo\nthree\n")
    repository.write_text("src/pkg/short.py", "one = 1\ntwo = 2\n")
    policy_path = repository.write_policy(source_threshold=2)
    repository.commit()
    assert not any(
        item.rule_id == "GF001-large-responsibility-owner"
        for item in scan_godfiles(
            load_git_inventory(repository.root),
            AuditPolicy.from_path(policy_path),
        )
    )


def test_nested_test_roots_use_components_without_prefix_collisions(tmp_path: Path) -> None:
    """Nested test roots select test thresholds without matching sibling prefixes."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("workspace/quality/tests/kernel.rs", "one\ntwo\nthree\n")
    repository.write_text("workspace/quality/testsuite/kernel.rs", "one\ntwo\nthree\n")
    repository.commit()

    candidates = scan_godfiles(
        load_git_inventory(repository.root),
        AuditPolicy(
            source_line_threshold=1,
            test_line_threshold=10,
            test_roots=("quality/tests",),
        ),
    )
    large_paths = {
        item.path for item in candidates if item.rule_id == "GF001-large-responsibility-owner"
    }
    assert "workspace/quality/tests/kernel.rs" not in large_paths
    assert "workspace/quality/testsuite/kernel.rs" in large_paths


def test_cross_language_metrics_bind_real_definitions_and_dependencies(tmp_path: Path) -> None:
    """Structural evidence reflects tracked TypeScript, Rust, Go, and Julia owners."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text(
        "web/controller.ts",
        "import { value } from './value';\n"
        "export function parseHTTPValue(input: string): string {\n"
        "  return input + value;\n}\n",
    )
    repository.write_text("web/value.ts", "export const value = 'ready';\n")
    repository.write_text("native/lib.rs", "mod controller;\nmod value;\n")
    repository.write_text(
        "native/controller.rs",
        "use crate::value::value;\n"
        "pub fn evaluate_signal(input: i32) -> i32 {\n    input + value()\n}\n",
    )
    repository.write_text("native/value.rs", "pub fn value() -> i32 { 1 }\n")
    repository.write_text(
        "service/controller.go",
        'package service\n\nimport "fmt"\n\ntype Engine struct{}\n\n'
        "func (engine *Engine) ComputeSignal(value int) int {\n"
        "    fmt.Print(value)\n    return value\n}\n",
    )
    repository.write_text(
        "julia/controller.jl",
        "using LinearAlgebra\nfunction solve_signal!(value)\n    return norm(value)\nend\n",
    )
    policy_path = repository.write_policy(source_threshold=1)
    repository.commit()

    candidates = scan_godfiles(
        load_git_inventory(repository.root),
        AuditPolicy.from_path(policy_path),
    )
    evidence = {
        item.path: item.evidence
        for item in candidates
        if item.rule_id == "GF001-large-responsibility-owner"
    }
    expected_definitions = {
        "web/controller.ts": 1,
        "native/controller.rs": 1,
        "service/controller.go": 2,
        "julia/controller.jl": 1,
    }
    for path, definition_count in expected_definitions.items():
        assert f"definitions={definition_count}" in evidence[path]
        assert "import_fanout=1" in evidence[path]
        assert "symbol_families=" in evidence[path]


def test_empty_and_invalid_python_owners_keep_bounded_metrics(tmp_path: Path) -> None:
    """Empty and syntactically invalid tracked owners neither crash nor invent symbols."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("src/pkg/empty.py", "")
    repository.write_text("src/pkg/broken.py", "def broken(:\n    pass\n")
    policy_path = repository.write_policy(source_threshold=1)
    repository.commit()

    candidates = scan_godfiles(
        load_git_inventory(repository.root),
        AuditPolicy.from_path(policy_path),
    )
    large = {
        item.path: item
        for item in candidates
        if item.rule_id == "GF001-large-responsibility-owner"
    }
    assert "src/pkg/empty.py" not in large
    assert "definitions=0" in large["src/pkg/broken.py"].evidence
    assert "import_fanout=0" in large["src/pkg/broken.py"].evidence


def test_registry_parser_reports_distinct_document_shape_failures(tmp_path: Path) -> None:
    """Tracked registries fail closed for invalid roots, file arrays, and row shapes."""
    repository = GitRepository.create(tmp_path / "repository")
    registry_path = "tools/module_size_policy.json"
    repository.write_text(registry_path, "{}")
    policy_path = repository.write_policy(registries=[registry_path])
    repository.commit()

    for document, message in (
        ([], "registry root must be an object"),
        ({"files": "rows"}, "registry files must be an array"),
        ({"files": [42]}, "registry row must be an object with string keys"),
    ):
        repository.write_text(registry_path, json.dumps(document))
        invalid = next(
            item
            for item in scan_godfiles(
                load_git_inventory(repository.root),
                AuditPolicy.from_path(policy_path),
            )
            if item.rule_id == "GF003-invalid-size-registry"
        )
        assert invalid.evidence == message


def test_registry_row_reports_unavailable_tracked_owner(tmp_path: Path) -> None:
    """A complete decision for an absent owner is explicit registry drift."""
    repository = GitRepository.create(tmp_path / "repository")
    registry_path = "tools/module_size_policy.json"
    repository.write_text(
        registry_path,
        json.dumps(
            {
                "files": [
                    {
                        "path": "src/pkg/absent.py",
                        "lines": 14,
                        "responsibility": "repository control owner",
                        "dependency_boundary": "standard library",
                        "reassess_when": "the owner is restored",
                    }
                ]
            }
        ),
    )
    policy_path = repository.write_policy(registries=[registry_path])
    repository.commit()

    drift = next(
        item
        for item in scan_godfiles(
            load_git_inventory(repository.root),
            AuditPolicy.from_path(policy_path),
        )
        if item.rule_id == "GF005-size-decision-drift"
    )
    assert drift.path == "src/pkg/absent.py"
    assert drift.evidence == "registered path unavailable; recorded_lines=14"


def test_deleted_registered_owner_is_tree_anchored_in_public_scan(tmp_path: Path) -> None:
    """A deleted tracked owner emits GF005 state evidence instead of crashing."""
    repository = GitRepository.create(tmp_path / "repository")
    owner = repository.write_text("src/pkg/owner.py", "VALUE = 1\nVALUE_2 = 2\n")
    registry_path = "tools/module_size_policy.json"
    repository.write_text(
        registry_path,
        json.dumps(
            {
                "files": [
                    {
                        "path": "src/pkg/owner.py",
                        "lines": 2,
                        "responsibility": "constant owner",
                        "dependency_boundary": "no dependencies",
                        "reassess_when": "the owner is restored",
                    }
                ]
            }
        ),
    )
    policy_path = repository.write_policy(registries=[registry_path])
    repository.commit()
    owner.unlink()

    report = scan_repository(repository.root, policy_path.relative_to(repository.root))
    drift = next(
        item
        for item in report.candidates
        if item.rule_id == "GF005-size-decision-drift" and item.path == "src/pkg/owner.py"
    )
    assert isinstance(drift.anchor, RepositoryTreeAnchor)
    assert drift.anchor.tree_oid == report.head_tree
    assert drift.anchor.tracked_content_sha256 == report.tracked_content_digest
    assert drift.evidence == "registered path unavailable; recorded_lines=2"


def test_a_large_stub_file_is_measured_like_a_module(tmp_path: Path) -> None:
    """Definitions and imports of a ``.pyi`` file count, and a broken one has none."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("src/pkg/owner.pyi", "import json\nfrom os import path\ndef f(): ...\n")
    repository.write_text("src/pkg/broken.pyi", "import json\ndef f(\nx = 1\n")
    policy_path = repository.write_policy(source_threshold=2)
    repository.commit()
    found = scan_godfiles(load_git_inventory(repository.root), AuditPolicy.from_path(policy_path))
    measured = {
        item.path: item.evidence.partition("threshold=2; ")[2]
        for item in found
        if item.rule_id == "GF001-large-responsibility-owner"
    }
    assert measured == {
        "src/pkg/owner.pyi": "definitions=1; import_fanout=2; symbol_families=none",
        "src/pkg/broken.pyi": "definitions=0; import_fanout=0; symbol_families=none",
    }
