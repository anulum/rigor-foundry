# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — say which known vulnerabilities affect a release
"""Write the vulnerability statements of a release (VEX) from its inventory and an audit.

The document is CycloneDX 1.6. It names every known vulnerability of a component that the
release installs, and says why the release is not affected. A release without any has an
empty list, which that format allows.

The inputs are the finished inventory of ``tools.finish_release_sbom``, the JSON report of
``pip-audit`` about ``requirements/runtime.txt`` and the reviewed analyses in
``.github/vex-analyses.json``. Nothing is written, so the release stops, when

- the audit does not answer for exactly the components of the inventory;
- a reported vulnerability has no analysis or more than one;
- an analysis fits no reported vulnerability, so that none outlives its reason;
- an analysis has a state in which a release may not go out. The states that may are
  ``not_affected`` with a justification of CycloneDX, ``false_positive``, ``resolved`` and
  ``resolved_with_pedigree``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tools._repository import ROOT, run
from tools.check_lock_inputs import package
from tools.finish_release_sbom import check_cyclonedx, serial_number

ANALYSES = ".github/vex-analyses.json"
STATES = frozenset({"not_affected", "false_positive", "resolved", "resolved_with_pedigree"})
"""The states of an analysis with which a release may go out."""
JUSTIFICATIONS = (
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
)
"""The reasons that CycloneDX 1.6 knows for ``not_affected``."""
_SERIAL = re.compile(r"urn:uuid:([0-9a-f-]{36})")

Component = tuple[str, str]
"""A component by its normalised name and its version."""


class VexError(ValueError):
    """An input has another form, or the release cannot go out with what it says."""


@dataclass(frozen=True)
class Analysis:
    """One reviewed analysis of a vulnerability in one component.

    Attributes
    ----------
    vulnerability : str
        The identifier of the advisory or one of its aliases.
    component : str
        The normalised name of the component.
    state : str
        One of ``STATES``.
    detail : str
        Why the state holds for this release.
    justification : str | None, default=None
        One of ``JUSTIFICATIONS`` for ``not_affected``, otherwise ``None``.
    """

    vulnerability: str
    component: str
    state: str
    detail: str
    justification: str | None = None


def read_analyses(document: object) -> list[Analysis]:
    """Return the reviewed analyses of a decoded file.

    Parameters
    ----------
    document : object
        The decoded ``.github/vex-analyses.json``.

    Returns
    -------
    list[Analysis]
        The analyses in the order of the file.

    Raises
    ------
    VexError
        The document has another form, an analysis lacks a text or has an unknown field, or
        a release may not go out with its state.
    """
    match document:
        case {"analyses": list(entries), **others} if not others:
            return [_analysis(entry) for entry in entries]
        case _:
            raise VexError('the analyses have to be {"analyses": [...]}')


def _analysis(entry: object) -> Analysis:
    """Return one analysis, or refuse it."""
    match entry:
        case {
            "id": str(name),
            "component": str(part),
            "state": str(state),
            "detail": str(why),
            **others,
        } if set(others) <= {"justification"} and all(text.strip() for text in (name, part, why)):
            reason = others.get("justification")
        case _:
            raise VexError(f"an analysis needs id, component, state and detail: {entry}")
    if state not in STATES:
        raise VexError(f"{name}: a release may not go out in the state {state!r}")
    match (state, reason):
        case ("not_affected", str(justification)) if justification in JUSTIFICATIONS:
            return Analysis(name, package(part), state, why.strip(), justification)
        case (other, None) if other != "not_affected":
            return Analysis(name, package(part), state, why.strip())
        case _:
            raise VexError(f"{name}: not_affected, and nothing else, takes a justification")


def _inventory(sbom: object) -> tuple[str, dict[str, Any], dict[Component, str]]:
    """Return the link to an inventory, its root, and the reference of every component."""
    match sbom:
        case {
            "serialNumber": str(serial),
            "version": int(version),
            "metadata": {"component": {"purl": str()} as root},
            "components": list(components),
        } if found := _SERIAL.fullmatch(serial):
            link = f"urn:cdx:{found[1]}/{version}"
        case _:
            raise VexError("the inventory is not one of tools.finish_release_sbom")
    references: dict[Component, str] = {}
    for component in components:
        match component:
            case {"name": str(name), "version": str(release), "bom-ref": str(reference)}:
                references[(package(name), release)] = f"{link}#{reference}"
            case _:
                raise VexError(f"a component has no name, version and reference: {component}")
    return link, root, references


def _audited(audit: object) -> dict[Component, list[tuple[str, list[str]]]]:
    """Return the identifier and the aliases of what an audit reports, by component."""
    match audit:
        case {"dependencies": list(dependencies)}:
            pass
        case _:
            raise VexError("the audit is no JSON report of pip-audit")
    found: dict[Component, list[tuple[str, list[str]]]] = {}
    for dependency in dependencies:
        match dependency:
            case {"name": str(name), "version": str(version), "vulns": list(reported)}:
                found[(package(name), version)] = [_reported(item) for item in reported]
            case _:
                raise VexError(f"the audit gives no answer for {dependency}")
    return found


def _reported(item: object) -> tuple[str, list[str]]:
    """Return the identifier and the sorted aliases of one reported vulnerability."""
    match item:
        case {"id": str(name), "aliases": list(aliases)} if all(
            isinstance(alias, str) for alias in aliases
        ):
            return name, sorted(aliases)
        case _:
            raise VexError(f"the audit reports a vulnerability without its names: {item}")


def _source(name: str) -> dict[str, str]:
    """Return where an advisory is published."""
    return {"name": "OSV", "url": f"https://osv.dev/vulnerability/{name}"}


def build_vex(
    sbom: object, audit: object, analyses: Sequence[Analysis], moment: datetime
) -> dict[str, Any]:
    """Return the vulnerability statements of a release.

    Parameters
    ----------
    sbom : object
        The decoded, finished inventory.
    audit : object
        The decoded JSON report of ``pip-audit``.
    analyses : Sequence[Analysis]
        The reviewed analyses.
    moment : datetime
        The time of the release commit, with its zone.

    Returns
    -------
    dict[str, Any]
        The CycloneDX 1.6 document. Each statement refers to its component in the inventory.

    Raises
    ------
    VexError
        The audit answers for other components, a reported vulnerability has not exactly one
        analysis, an analysis fits nothing that was reported, or the time has no zone.
    """
    if moment.tzinfo is None:
        raise VexError("the release time has no time zone")
    link, root, references = _inventory(sbom)
    audited = _audited(audit)
    if set(audited) != set(references):
        raise VexError("the audit does not answer for exactly the components of the inventory")
    unused = list(analyses)
    statements: list[dict[str, Any]] = []
    for (name, version), reported in sorted(audited.items()):
        for identifier, aliases in reported:
            fitting = [
                item
                for item in analyses
                if item.component == name and item.vulnerability in {identifier, *aliases}
            ]
            if len(fitting) != 1:
                raise VexError(f"{identifier} in {name} {version} needs exactly one analysis")
            analysis = {"state": fitting[0].state, "detail": fitting[0].detail}
            if fitting[0].justification is not None:
                analysis["justification"] = fitting[0].justification
            unused = [item for item in unused if item != fitting[0]]
            statements.append(
                {
                    "bom-ref": f"{identifier}@{name}=={version}",
                    "id": identifier,
                    "source": _source(identifier),
                    "references": [{"id": alias, "source": _source(alias)} for alias in aliases],
                    "affects": [{"ref": references[(name, version)]}],
                    "analysis": analysis,
                }
            )
    if unused:
        raise VexError(f"nothing was reported for {[item.vulnerability for item in unused]}")
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial_number(f"{root['purl']}#vex"),
        "version": 1,
        "metadata": {
            "timestamp": moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                field: root[field]
                for field in ("bom-ref", "name", "version", "type", "purl")
                if field in root
            },
            "properties": [
                {"name": "rigor-foundry:vex:inventory", "value": link},
                {"name": "rigor-foundry:vex:audited-components", "value": str(len(references))},
            ],
        },
        "vulnerabilities": statements,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Write the statements of the release that is checked out.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        The arguments, or ``None`` for those of the process.

    Returns
    -------
    int
        0 when the document was written, 1 when it was refused.
    """
    parser = argparse.ArgumentParser(description="Write the vulnerability statements.")
    parser.add_argument("--sbom", type=Path, required=True, help="the finished inventory")
    parser.add_argument("--audit", type=Path, required=True, help="pip-audit's JSON report")
    parser.add_argument("--root", type=Path, default=ROOT, help="the checkout of the release")
    parser.add_argument("--output", type=Path, required=True, help="the new file")
    arguments = parser.parse_args(argv)
    try:
        sbom, audit, reviewed = (
            json.loads(path.read_text(encoding="utf-8"))
            for path in (arguments.sbom, arguments.audit, arguments.root / ANALYSES)
        )
        committed = run("git", "show", "-s", "--format=%cI", "HEAD", cwd=arguments.root)
        document = build_vex(
            sbom, audit, read_analyses(reviewed), datetime.fromisoformat(committed.stdout.strip())
        )
        check_cyclonedx(document)
        with arguments.output.open("x", encoding="utf-8") as target:
            target.write(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    except (OSError, ValueError) as fault:
        print(f"vulnerability statements refused: {fault}", file=sys.stderr)
        return 1
    print(f"{arguments.output}: {len(document['vulnerabilities'])} statement(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
