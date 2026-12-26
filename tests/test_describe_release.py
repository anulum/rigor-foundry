# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the inventory and the vulnerability statements of a release
"""Exercise both documents through their functions and through the commands."""

from __future__ import annotations

import copy
import json
import os
import subprocess
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT
from tools.build_release_vex import (
    ANALYSES,
    JUSTIFICATIONS,
    STATES,
    Analysis,
    VexError,
    build_vex,
    read_analyses,
)
from tools.finish_release_sbom import SbomError, finish_sbom, serial_number

MOMENT = datetime(2027, 1, 7, 11, 15, 51, tzinfo=timezone(timedelta(hours=1)))
PURL = "pkg:pypi/demo-package@1.1.0"
LINK = "urn:cdx:" + serial_number(PURL).removeprefix("urn:uuid:") + "/1"
YAML = {
    "bom-ref": "PyYAML==6.0.5",
    "name": "PyYAML",
    "purl": "pkg:pypi/pyyaml@6.0.5",
    "type": "library",
    "version": "6.0.5",
}
"""One component as ``cyclonedx-py environment`` writes it."""
HOME = {"type": "website", "url": "https://example.org/"}
WRITTEN: dict[str, Any] = {
    "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "metadata": {
        "component": {
            "bom-ref": "root-component",
            "name": "Demo_Package",
            "type": "library",
            "version": "1.1.0",
            "externalReferences": [HOME],
        }
    },
    "components": [YAML],
}
REPORTED = {"id": "PYSEC-2099-1", "fix_versions": [], "aliases": ["GHSA-b", "CVE-2099-1"]}
CFFI = {"name": "cffi", "version": "2.0.0", "vulns": []}
REASON = "code_not_reachable"
REVIEWED = Analysis("CVE-2099-1", "pyyaml", "not_affected", "Never loads tags.", REASON)


def _finished() -> dict[str, Any]:
    """Return the finished inventory of the release."""
    return finish_sbom(WRITTEN, "demo.package", "1.1.0", "owner/repository")


def _audit(*reported: dict[str, Any]) -> dict[str, Any]:
    """Return a report of ``pip-audit`` about the one component."""
    found = {"name": "pyyaml", "version": "6.0.5", "vulns": list(reported)}
    return {"dependencies": [found], "fixes": []}


def test_the_finished_inventory_names_the_release_and_nothing_else_changes() -> None:
    """The passed document stays, and a second run changes nothing."""
    before = copy.deepcopy(WRITTEN)
    finished = _finished()
    source = {"type": "vcs", "url": "https://github.com/owner/repository"}
    expected = copy.deepcopy(WRITTEN)
    expected["serialNumber"] = serial_number(PURL)
    expected["metadata"]["component"].update(purl=PURL, externalReferences=[HOME, source])
    assert finished == expected
    assert before == WRITTEN
    assert finish_sbom(finished, "demo-package", "1.1.0", "owner/repository") == finished


def test_the_serial_number_follows_from_the_release() -> None:
    """Every build of a release has the same one, and the next release has another."""
    assert serial_number(PURL) == "urn:uuid:3722606c-d792-5a88-a7e2-943678b98424"
    assert serial_number(PURL) != serial_number(PURL + "#vex")


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"specVersion": "1.5"}, "no CycloneDX 1.6 inventory"),
        ({"components": []}, "no CycloneDX 1.6 inventory"),
        ({"components": {"a": 1}}, "no CycloneDX 1.6 inventory"),
        ({"metadata": {}}, "no CycloneDX 1.6 inventory"),
        (
            {"metadata": {"component": {"name": "other", "version": "1.1.0"}}},
            "inventory of demo-package 1.1.0",
        ),
        (
            {"metadata": {"component": {"name": "demo-package", "version": "1.0"}}},
            "inventory of demo-package 1.1.0",
        ),
        ({"components": [YAML, {**YAML, "purl": "pkg:pypi/pyyaml@6.0.4"}]}, "no package URL"),
        ({"components": [{**YAML, "purl": "pkg:pypi/PyYAML@6.0.5"}]}, "no package URL"),
        ({"components": [{"name": "PyYAML", "version": "6.0.5"}]}, "no package URL"),
        ({"components": ["PyYAML"]}, "no package URL"),
    ],
)
def test_an_inventory_of_something_else_is_refused(changes: dict[str, Any], reason: str) -> None:
    """The root is the release, and every component is identified."""
    with pytest.raises(SbomError, match=reason):
        finish_sbom({**WRITTEN, **changes}, "demo-package", "1.1.0", "owner/repository")


@pytest.mark.parametrize("repository", ["owner", "owner/", "a/b/c", "https://x/y", "o w/r"])
def test_a_repository_is_an_owner_and_a_name(repository: str) -> None:
    """The reference to the source is made only from such a name."""
    with pytest.raises(SbomError, match="is not owner/name"):
        finish_sbom(WRITTEN, "demo-package", "1.1.0", repository)


def test_a_release_without_a_known_vulnerability_says_so() -> None:
    """The list is empty, and the document says how many components were asked about."""
    assert build_vex(_finished(), _audit(), [], MOMENT) == {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial_number(PURL + "#vex"),
        "version": 1,
        "metadata": {
            "timestamp": "2027-01-07T10:15:51Z",
            "component": {
                "bom-ref": "root-component",
                "name": "Demo_Package",
                "version": "1.1.0",
                "type": "library",
                "purl": PURL,
            },
            "properties": [
                {"name": "rigor-foundry:vex:inventory", "value": LINK},
                {"name": "rigor-foundry:vex:audited-components", "value": "1"},
            ],
        },
        "vulnerabilities": [],
    }


def test_a_statement_names_the_component_the_aliases_and_the_reason() -> None:
    """An analysis may name an alias; the statement has the identifier of the report."""
    resolved = Analysis("PYSEC-2099-2", "pyyaml", "resolved", "Repaired in the lock.")
    second = {"id": "PYSEC-2099-2", "aliases": []}
    document = build_vex(_finished(), _audit(REPORTED, second), [resolved, REVIEWED], MOMENT)
    osv = "https://osv.dev/vulnerability/"
    affects = [{"ref": f"{LINK}#PyYAML==6.0.5"}]
    assert document["vulnerabilities"] == [
        {
            "bom-ref": "PYSEC-2099-1@pyyaml==6.0.5",
            "id": "PYSEC-2099-1",
            "source": {"name": "OSV", "url": osv + "PYSEC-2099-1"},
            "references": [
                {"id": "CVE-2099-1", "source": {"name": "OSV", "url": osv + "CVE-2099-1"}},
                {"id": "GHSA-b", "source": {"name": "OSV", "url": osv + "GHSA-b"}},
            ],
            "affects": affects,
            "analysis": {
                "state": "not_affected",
                "detail": "Never loads tags.",
                "justification": REASON,
            },
        },
        {
            "bom-ref": "PYSEC-2099-2@pyyaml==6.0.5",
            "id": "PYSEC-2099-2",
            "source": {"name": "OSV", "url": osv + "PYSEC-2099-2"},
            "references": [],
            "affects": affects,
            "analysis": {"state": "resolved", "detail": "Repaired in the lock."},
        },
    ]


@pytest.mark.parametrize(
    ("reported", "analyses", "reason"),
    [
        ([REPORTED], [], "PYSEC-2099-1 in pyyaml 6.0.5 needs exactly one analysis"),
        ([REPORTED], [REVIEWED, REVIEWED], "needs exactly one analysis"),
        ([REPORTED], [Analysis("CVE-2099-1", "cffi", "resolved", "x")], "exactly one analysis"),
        ([REPORTED], [Analysis("CVE-2099-3", "pyyaml", "resolved", "x")], "exactly one analysis"),
        ([], [REVIEWED], r"nothing was reported for \['CVE-2099-1'\]"),
        ([{"id": "PYSEC-2099-1"}], [REVIEWED], "without its names"),
        ([{"id": 1, "aliases": []}], [], "without its names"),
        ([{"id": "a", "aliases": [1]}], [], "without its names"),
        (["PYSEC-2099-1"], [], "without its names"),
    ],
)
def test_a_vulnerability_and_an_analysis_belong_together(
    reported: list[Any], analyses: list[Analysis], reason: str
) -> None:
    """Neither an open vulnerability nor a stale analysis goes out with a release."""
    with pytest.raises(VexError, match=reason):
        build_vex(_finished(), _audit(*reported), analyses, MOMENT)


@pytest.mark.parametrize(
    ("audit", "reason"),
    [
        ({"dependencies": []}, "exactly the components"),
        ({"dependencies": [{"name": "pyyaml", "version": "6.0.4", "vulns": []}]}, "exactly the"),
        ({"dependencies": [CFFI, *_audit()["dependencies"]]}, "exactly the components"),
        ({"dependencies": [{"name": "pyyaml", "skip_reason": "x"}]}, "no answer for"),
        ({"dependencies": {}}, "no JSON report of pip-audit"),
        ([], "no JSON report of pip-audit"),
    ],
)
def test_a_partial_audit_is_no_answer(audit: object, reason: str) -> None:
    """The report has to hold every component of the inventory and no other."""
    with pytest.raises(VexError, match=reason):
        build_vex(_finished(), audit, [], MOMENT)


def test_the_audit_may_spell_a_component_in_another_way() -> None:
    """Names are compared in their normal form, as the package index does."""
    spelled = {"dependencies": [{**_audit()["dependencies"][0], "name": "Py_YAML"}]}
    inventory = {**_finished(), "components": [{**YAML, "name": "Py.YAML"}]}
    document = build_vex(inventory, spelled, [], MOMENT)
    assert document["metadata"]["properties"][1]["value"] == "1"


def test_a_release_without_a_reference_of_its_own_gets_none() -> None:
    """CycloneDX lets the root go without ``bom-ref``, and nothing is made up for it."""
    inventory = _finished()
    del inventory["metadata"]["component"]["bom-ref"]
    component = build_vex(inventory, _audit(), [], MOMENT)["metadata"]["component"]
    assert set(component) == {"name", "version", "type", "purl"}


def test_only_a_finished_inventory_is_read() -> None:
    """The statements refer to its serial number and to the names of its components."""
    with pytest.raises(VexError, match=r"not one of tools\.finish_release_sbom"):
        build_vex(WRITTEN, _audit(), [], MOMENT)
    with pytest.raises(VexError, match=r"not one of tools\.finish_release_sbom"):
        build_vex({**_finished(), "serialNumber": "urn:uuid:1"}, _audit(), [], MOMENT)
    with pytest.raises(VexError, match="no name, version and reference"):
        build_vex({**_finished(), "components": [{"name": "PyYAML"}]}, _audit(), [], MOMENT)
    with pytest.raises(VexError, match="no time zone"):
        build_vex(_finished(), _audit(), [], MOMENT.replace(tzinfo=None))


def test_the_reviewed_analyses_are_read_in_order() -> None:
    """Every state with which a release may go out is accepted, with its justification."""
    entry = {"id": "CVE-2099-1", "component": "Py_YAML", "detail": " Reason. "}
    states = sorted(STATES - {"not_affected"})
    entries: list[dict[str, str]] = [
        *({**entry, "state": state} for state in states),
        *({**entry, "state": "not_affected", "justification": why} for why in JUSTIFICATIONS),
    ]
    read = read_analyses({"analyses": entries})
    assert [(item.state, item.justification) for item in read] == [
        *((state, None) for state in states),
        *(("not_affected", why) for why in JUSTIFICATIONS),
    ]
    assert {(item.vulnerability, item.component, item.detail) for item in read} == {
        ("CVE-2099-1", "py-yaml", "Reason.")
    }
    field = "state"
    with pytest.raises(FrozenInstanceError):
        setattr(read[0], field, "exploitable")


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"state": "exploitable"}, "may not go out in the state 'exploitable'"),
        ({"state": "in_triage"}, "may not go out in the state 'in_triage'"),
        ({"state": "not_affected"}, "and nothing else, takes a justification"),
        ({"state": "not_affected", "justification": "trust me"}, "takes a justification"),
        ({"state": "not_affected", "justification": [REASON]}, "takes a justification"),
        ({"justification": REASON}, "takes a justification"),
        ({"detail": "  "}, "needs id, component, state and detail"),
        ({"id": ""}, "needs id, component, state and detail"),
        ({"component": 1}, "needs id, component, state and detail"),
        ({"until": "2099-01-01"}, "needs id, component, state and detail"),
    ],
)
def test_an_analysis_that_proves_nothing_is_refused(changes: dict[str, Any], reason: str) -> None:
    """An open state, a missing reason and an unknown field stop the release."""
    entry = {"id": "CVE-2099-1", "component": "pyyaml", "state": "resolved", "detail": "Reason."}
    with pytest.raises(VexError, match=reason):
        read_analyses({"analyses": [{**entry, **changes}]})


@pytest.mark.parametrize("document", [[], {}, {"analyses": {}}, {"analyses": [], "note": "x"}])
def test_the_file_of_analyses_has_one_form(document: object) -> None:
    """A renamed or additional member would hide an analysis."""
    with pytest.raises(VexError, match="have to be"):
        read_analyses(document)


def _tool(name: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    """Run one command with the Python that holds the locked quality tools."""
    return subprocess.run(
        [os.environ["RIGOR_DOCUMENTATION_PYTHON"], "-m", f"tools.{name}", *arguments],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


def test_the_commands_describe_a_committed_release(tmp_path: Path) -> None:
    """Both documents hold against the published schema, and a refused one is not written."""
    repository = GitRepository.create(tmp_path / "demo")
    root = repository.root
    repository.write_text(
        "pyproject.toml", '[project]\nname = "demo-package"\nversion = "1.1.0"\n'
    )
    repository.write_text(ANALYSES, (ROOT / ANALYSES).read_text(encoding="utf-8"))
    repository.commit()
    committed = repository.git_command("show", "-s", "--format=%cI", "HEAD").stdout.strip()
    sbom, audit, vex = (tmp_path / f"{name}.json" for name in ("sbom", "audit", "vex"))
    sbom.write_text(json.dumps(WRITTEN), encoding="utf-8")
    audit.write_text(json.dumps(_audit()), encoding="utf-8")
    finish = ("finish_release_sbom", str(sbom), "--repository", "owner/repository")
    finished = _tool(*finish, "--root", str(root))
    assert (finished.returncode, finished.stderr) == (0, "")
    assert finished.stdout == f"{sbom}: 1 component(s) of demo-package\n"
    assert json.loads(sbom.read_text(encoding="utf-8")) == _finished()

    build = [
        *("build_release_vex", "--sbom", str(sbom), "--audit", str(audit)),
        *("--root", str(root), "--output", str(vex)),
    ]
    built = _tool(*build)
    assert (built.returncode, built.stdout) == (0, f"{vex}: 0 statement(s)\n")
    moment = datetime.fromisoformat(committed)
    assert json.loads(vex.read_text(encoding="utf-8")) == build_vex(
        _finished(), _audit(), [], moment
    )
    assert moment.astimezone(UTC).tzinfo is UTC
    again = _tool(*build)
    assert again.returncode == 1
    assert "vulnerability statements refused: " in again.stderr
    assert "File exists" in again.stderr

    altered = _finished()
    altered["metadata"]["component"]["type"] = "nonsense"
    sbom.write_text(json.dumps(altered), encoding="utf-8")
    vex.unlink()
    refused = _tool(*build)
    assert (refused.returncode, vex.exists()) == (1, False)
    assert "refused: the document does not hold against CycloneDX 1.6" in refused.stderr


def test_a_document_against_the_schema_is_not_written(tmp_path: Path) -> None:
    """The inventory stays as it was when its completed form does not hold."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo-package"\nversion = "1.1.0"\n', encoding="utf-8"
    )
    sbom = tmp_path / "sbom.json"
    before = json.dumps({**WRITTEN, "components": [{**YAML, "type": "nonsense"}]})
    sbom.write_text(before, encoding="utf-8")
    refused = _tool(
        "finish_release_sbom",
        str(sbom),
        "--repository",
        "owner/repository",
        "--root",
        str(tmp_path),
    )
    assert refused.returncode == 1
    assert "inventory refused: the document does not hold against CycloneDX 1.6" in refused.stderr
    assert sbom.read_text(encoding="utf-8") == before


def test_a_project_without_a_version_is_refused(tmp_path: Path) -> None:
    """The missing name is said in one line, and the inventory stays as it was."""
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo-package"\n', "utf-8")
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps(WRITTEN), encoding="utf-8")
    command = ("finish_release_sbom", str(sbom), "--repository", "owner/repository")
    refused = _tool(*command, "--root", str(tmp_path))
    assert (refused.returncode, refused.stderr) == (1, "inventory refused: 'version'\n")
    assert json.loads(sbom.read_text(encoding="utf-8")) == WRITTEN


def test_the_committed_analyses_are_read() -> None:
    """A malformed file is found here and not at the release."""
    read_analyses(json.loads((ROOT / ANALYSES).read_text(encoding="utf-8")))
