# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — test authenticity scanner tests
"""Exercise authenticity rules over real tracked source and test files."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.models import AuditPolicy
from rigor_foundry.test_authenticity import scan_test_authenticity


def test_authenticity_scanner_reports_every_registered_signal(tmp_path: Path) -> None:
    """Tracked audit inputs expose doubles, exclusions, bypasses, and weak contracts."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text(
        "src/pkg/core.py",
        "def public() -> int:\n    return 1\n\ndef _hidden() -> int:\n    return 2\n",
    )
    lines = [
        "import unittest." + "mock",
        "import sys",
        "from pkg.core import _hidden",
        "",
        "# pragma:" + " no cover",
        "RIGOR_SENTINEL_5ab7d641 = 'private'  # no" + "qa: E501",
        "value: int = 'x'  # type:" + " ignore[assignment]",
        "sys." + "modules['pkg.optional'] = object()",
        "record = " + "fa" + "ke_record",
        "",
        "def test_without_contract() -> None:",
        "    _hidden()",
        "",
        "@pytest.mark." + "skip(reason='boundary')",
        "def test_skipped() -> None:",
        "    assert True",
    ]
    repository.write_text("tests/test_coverage.py", "\n".join(lines) + "\n")
    repository.write_text("tests/test_broken.py", "def test_broken(:\n")
    repository.write_text(
        "tests/test_public.py",
        "from pkg.core import public\n\ndef test_public() -> None:\n    assert public() == 1\n",
    )
    policy_path = repository.write_policy()
    repository.commit()

    policy = AuditPolicy.from_path(policy_path)
    candidates = scan_test_authenticity(load_git_inventory(repository.root), policy)
    rule_ids = {item.rule_id for item in candidates}
    assert {
        "TA001-test-double",
        "TA002-synthetic-fixture",
        "TA003-skip-or-xfail",
        "TA004-coverage-exclusion",
        "TA005-lint-suppression",
        "TA006-type-suppression",
        "TA007-module-injection",
        "TA008-coverage-bucket-name",
        "TA009-unparseable-python-test",
        "TA010-smoke-only-test",
        "TA011-private-production-surface",
    }.issubset(rule_ids)
    private = [item for item in candidates if item.rule_id == "TA011-private-production-surface"]
    assert any(item.symbol.startswith("_hidden;") for item in private)
    assert not any(item.path == "tests/test_public.py" for item in candidates)
    serialised = json.dumps([item.to_dict() for item in candidates], sort_keys=True)
    assert "RIGOR_SENTINEL_5ab7d641" not in serialised
    exempt = {"TA008-coverage-bucket-name", "TA009-unparseable-python-test"}
    assert all(
        "line_sha256=" in item.evidence for item in candidates if item.rule_id not in exempt
    )


def test_authenticity_scanner_accepts_real_observable_contract_forms(tmp_path: Path) -> None:
    """Assertions and explicit exception contracts do not become smoke-only candidates."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("src/pkg/core.py", "def divide() -> None:\n    raise ValueError('x')\n")
    repository.write_text(
        "tests/test_core.py",
        "import pytest\nfrom pkg.core import divide\n\n"
        "def test_divide() -> None:\n    with pytest.raises(ValueError):\n        divide()\n",
    )
    policy_path = repository.write_policy()
    repository.commit()
    candidates = scan_test_authenticity(
        load_git_inventory(repository.root),
        AuditPolicy.from_path(policy_path),
    )
    assert not any(item.rule_id == "TA010-smoke-only-test" for item in candidates)


def test_authenticity_nested_test_roots_reject_component_prefix_collisions(
    tmp_path: Path,
) -> None:
    """Only the complete nested test-root sequence activates test-only rules."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("workspace/quality/tests/check.rs", "let value = Mock::new();\n")
    repository.write_text("workspace/quality/testsuite/check.rs", "let value = Mock::new();\n")
    repository.commit()

    candidates = scan_test_authenticity(
        load_git_inventory(repository.root),
        AuditPolicy(test_roots=("quality/tests",)),
    )
    doubled_paths = {item.path for item in candidates if item.rule_id == "TA001-test-double"}
    assert doubled_paths == {"workspace/quality/tests/check.rs"}


def test_private_names_are_found_through_every_name_of_a_package(tmp_path: Path) -> None:
    """An alias and the bare name lead to a private name, a foreign package does not."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("src/pkg/core.py", "_hidden = print\n")
    repository.write_text(
        "tests/test_core.py",
        "import json\n"
        "import pkg.core as core\n"
        "import pkg.core\n"
        "def test_calls_without_a_name() -> None:\n"
        "    core._hidden(1)(2)\n"
        "    pkg._other, pkg.__name__, json._default_encoder, core.public, x.pkg._far\n",
    )
    repository.commit()
    found = scan_test_authenticity(load_git_inventory(repository.root), AuditPolicy())
    assert [(item.rule_id[:5], item.anchor.line_start, item.symbol) for item in found] == [
        ("TA010", 4, "test_calls_without_a_name"),
        ("TA011", 5, "core._hidden; occurrences=2"),
    ]


# One line for each form that the rules on text know. Each is put together from two parts, so
# that this file holds none of them.
_FORMS = {
    "TA001": (
        ("def test(mon", "keypatch): ..."),
        ("x: pytest.Mon", "keyPatch"),
        ("from unittest.mo", "ck import x"),
        ("Magic", "Mock()"),
        ("x = Mo", "ck()"),
        ("def test(mo", "cker): ..."),
        ("with pa", "tch ('a.b'):"),
        ("jes", "t.mock('a')"),
        ("jes", "t.spyOn(a, 'b')"),
        ("vi.mo", "ck('a')"),
        ("vi.spy", "On(a, 'b')"),
        ("v", "i.fn()"),
        ("v", "i.stubGlobal('a')"),
        ("v", "i.useFakeTimers()"),
        ("sin", "on.mock(a)"),
        ("sin", "on.stub(a)"),
        ("sin", "on.spy(a)"),
        ("use mo", "ckall::automock;"),
    ),
    "TA002": (
        ("a_f = fa", "ke"),
        ("from f", "aker import x"),
        ("MOC", "KED = 1"),
        ("st", "ub_server()"),
        ("Du", "mmy()"),
        ("TO", "Y_MODEL"),
        ("\u017f", "tub = 1"),
    ),
    "TA003": (
        ("@pytest.mark.sk", "ip"),
        ("@pytest.mark.sk", "ipif(x)"),
        ("@pytest.mark.xf", "ail"),
        ("pytest.sk", "ip('a')"),
        ("pytest.xf", "ail('a')"),
        ("pytest.importors", "kip('a')"),
        ("@unittest.sk", "ip"),
        ("self.sk", "ipTest('a')"),
        ("#[igno", "re]"),
        ("@test_sk", "ip f()"),
        ("@test_bro", "ken f()"),
        ("describe.sk", "ip ('a')"),
        ("it.sk", "ip('a')"),
        ("t.Sk", "ip('a')"),
    ),
    "TA004": (
        ("# pragma:  no", " cover"),
        ("# coverage: igno", "re"),
        ("/* istanbul  igno", "re next */"),
        ("/* c8 igno", "re next */"),
        ("# lcov_", "excl"),
    ),
    "TA005": (("# no", "qa"), ("// eslint-dis", "able"), ("# ruff: no", "qa"), ("# no", "sec")),
    "TA006": (("# type:igno", "re"), ("// @ts-igno", "re"), ("// @ts-expect", "-error")),
    "TA007": (("sys.mod", "ules ['a']"), ("require.ca", "che"), ("moduleName", "Mapper: 1")),
}


# Lines that hold a word of the rule and yet none of its forms.
_NEAR_FORMS = {
    "TA001": "dispatch(event)",
    "TA002": "an unmocked call",
    "TA003": "three files skipped",
    "TA004": "an ignored line",
    "TA005": "eslint-config",
    "TA006": "an ignored type",
    "TA007": "sys.modules.get('a')",
}


@pytest.mark.parametrize("rule", sorted(_FORMS))
def test_a_word_of_a_text_rule_alone_is_no_form(rule: str, tmp_path: Path) -> None:
    """A word only says where to look; the form decides, also beside a real one."""
    repository = GitRepository.create(tmp_path / "repository")
    near, (left, right) = _NEAR_FORMS[rule], _FORMS[rule][0]
    repository.write_text("tests/near.txt", f"{near}\n")
    repository.write_text("tests/both.txt", f"{near}\n{left}{right}\n{near}\n")
    repository.commit()
    found = scan_test_authenticity(load_git_inventory(repository.root), AuditPolicy())
    assert [
        (item.path, item.anchor.line_start, item.symbol)
        for item in found
        if item.rule_id.startswith(rule)
    ] == [("tests/both.txt", 2, "occurrences=1")]


@pytest.mark.parametrize("rule", sorted(_FORMS))
def test_every_form_of_a_text_rule_is_found_on_its_line(rule: str, tmp_path: Path) -> None:
    """The words that are searched first leave out no form, and other lines do not count."""
    repository = GitRepository.create(tmp_path / "repository")
    forms = _FORMS[rule]
    for number, (left, right) in enumerate(forms):
        repository.write_text(f"tests/form_{number:02d}.txt", f"first\n{left}{right}\nlast\n")
        # The same words on two lines are no form, and neither is a single part of it.
        repository.write_text(f"tests/part_{number:02d}.txt", f"{left}\n{right}\n")
    repository.commit()
    found = scan_test_authenticity(load_git_inventory(repository.root), AuditPolicy())
    lines = {
        item.path: (item.anchor.line_start, item.symbol)
        for item in found
        if item.rule_id.startswith(rule) and "form_" in item.path
    }
    assert lines == {
        f"tests/form_{number:02d}.txt": (2, "occurrences=1") for number in range(len(forms))
    }
