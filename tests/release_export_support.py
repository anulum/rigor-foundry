# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a real release for the export tests
"""Build a committed, tagged and audited release with every file an export reads."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from repository_audit_git_repository import GitRepository
from signing_fixtures import trust_store
from standards_support import (
    compile_pack,
    practice_entry,
    profile,
    registry_bytes,
    registry_sha256,
    registry_with_practices,
    tier0_result_for,
)

from rigor_foundry.effective_profile import (
    AdapterLock,
    EffectiveControl,
    EffectiveProfileLock,
    PackVerification,
)
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.language_capabilities import LanguageName
from rigor_foundry.locked_repository import LockedRepository
from rigor_foundry.project_profile import (
    REQUIRED_INTENT_CATEGORIES,
    PackSelection,
    ProjectIntent,
    ProjectProfile,
    RequirementBinding,
    RequirementCategory,
)
from rigor_foundry.release_export import ReleaseFiles
from rigor_foundry.standard_pack import StandardPack
from rigor_foundry.standards_applicability import parse_repository_profile
from rigor_foundry.standards_assessment import render_adapter_locks
from rigor_foundry.standards_audit import (
    StandardsAssessments,
    StandardsClaims,
    StandardsInputs,
    audit_standards,
)
from rigor_foundry.standards_registry import parse_registry, repository_kinds
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

WORKFLOW = ".github/workflows/ci.yml"
CLAIMS = "conformance/claims.json"
STANDARDS = "conformance/standards.json"
REPOSITORY = "anulum/demo"
JOB_URL = "https://github.com/anulum/demo/actions/runs/7/job/1"
NO_COUNTERPART = {"ids": [], "no_counterpart": "the source has no such criterion"}
TYPING = {
    "openssf": {"ids": ["static_analysis"], "no_counterpart": None},
    "ssdf": {"ids": ["PW.7.2"], "no_counterpart": None},
}
REGISTRY = registry_with_practices(
    practice_entry("static-typing", ["F04"], **TYPING),
    practice_entry("test-coverage", ["C10"], openssf=NO_COUNTERPART, ssdf=NO_COUNTERPART),
    practice_entry("automated-tests", [], openssf=NO_COUNTERPART, ssdf=NO_COUNTERPART),
)
SOURCES = {
    "README.md": '<p align="center">\n<a>\n<img src="protoscience_logo.svg">\n</a></p>\n',
    "LICENSE": "Apache\n",
    "SECURITY.md": "Report here.\n",
    "CONTRIBUTING.md": "Contribute here.\n",
    "REUSE.toml": '[[annotations]]\npath = ["**"]\nSPDX-License-Identifier = "Apache-2.0"\n',
    "pyproject.toml": '[project]\nname = "demo"\nversion = "1.2.0"\nlicense = "Apache-2.0"\n',
    "coverage.json": '{"value": "99%"}\n',
    "CHANGELOG.md": "# Changelog\n\n## [1.2.0] - 2026-12-31\n\n## [1.1.0] - 2026-07-21\n",
    WORKFLOW: "name: CI\non: push\njobs:\n  quality:\n    runs-on: ubuntu-24.04\n",
}


def sha256(text: str) -> str:
    """Return the SHA-256 of a text's bytes."""
    return hashlib.sha256(text.encode()).hexdigest()


def claim(control: str, **changes: str) -> dict[str, str]:
    """Return the claim of one control, without a proof unless one is given."""
    name = control.split("/", 1)[1]
    return {"name": f"The {name}", "topic": name, "stage": "release", **changes}


ON_JOB = {"workflow": WORKFLOW, "job": "quality"}


def scanner(version: str = "1.0.0") -> AdapterLock:
    """Return the lock of the one tool that the test registry asks for."""
    return AdapterLock.build(
        adapter_id="rigor-scan",
        version=version,
        executable_digest="5" * 64,
        config_digest="6" * 64,
        command_digest="7" * 64,
        environment_digest="8" * 64,
        domains=("application-security",),
    )


def standard_row(standard_id: str, status: str, path: str) -> dict[str, Any]:
    """Return one row of the standards profile with a committed file as its evidence."""
    proof = sha256(SOURCES[path])
    return {
        "standard_id": standard_id,
        "status": status,
        "evidence_artifacts": [{"path": path, "sha256": proof}],
        "evidence_sha256": proof,
    }


STANDARD_ROWS: list[dict[str, Any]] = [
    standard_row("sbom-core", "conformance-tested", "LICENSE"),
    standard_row("signed-releases", "implements", "SECURITY.md"),
    {"standard_id": "market-law", "status": "aligned"},
    {"standard_id": "future-crypto", "status": "planned"},
]
CONTROLS = {
    "core/sbom-core": {"path": "LICENSE", **ON_JOB},
    "core/signed-releases": {"path": "SECURITY.md"},
    "core/market-law": {"path": "SECURITY.md"},
    "core/demo-licensing": {},
    "domain/demo-badged": {},
    "domain/future-crypto": {},
    "practices/static-typing": {"path": "pyproject.toml", **ON_JOB},
    "practices/test-coverage": {"path": "coverage.json", "value": "99%"},
    "practices/automated-tests": dict(ON_JOB),
}


@dataclass(frozen=True)
class Parts:
    """What a test changes; the defaults give a release that is exported.

    ``name`` is the repository that the audit, its profile and the lock name.
    ``facts`` changes the repository facts of the lock; None leaves them out.
    ``audited_tools`` are the adapter locks that the audit reads; None gives it none.
    ``locked_tools`` are the tools that the lock names.
    """

    claims: Mapping[str, Mapping[str, str]] = field(
        default_factory=lambda: {name: claim(name, **more) for name, more in CONTROLS.items()}
    )
    sources: Mapping[str, str] = field(default_factory=dict)
    standards: list[dict[str, Any]] | None = field(default_factory=lambda: STANDARD_ROWS)
    cells: Mapping[str, str] = field(default_factory=dict)
    unjudged: Mapping[str, tuple[LanguageName, ...]] = field(default_factory=dict)
    languages: tuple[LanguageName, ...] = ("python", "rust")
    profile: Mapping[str, Any] = field(default_factory=dict)
    missing_adapters: frozenset[str] = frozenset()
    waived: frozenset[str] = frozenset()
    accepted: frozenset[str] = frozenset()
    tag: str | None = None
    name: str = "demo"
    facts: Mapping[str, str] | None = field(default_factory=dict)
    audited_tools: tuple[AdapterLock, ...] | None = (scanner(),)
    locked_tools: tuple[AdapterLock, ...] = (scanner(),)


@dataclass(frozen=True)
class Release:
    """One committed release and the files about it."""

    repository: GitRepository
    tree: CommittedTree
    files: ReleaseFiles

    def with_json(self, name: str, **changes: Any) -> ReleaseFiles:
        """Return the files with some top-level fields of one JSON file changed."""
        document = json.loads(getattr(self.files, name))
        changed: dict[str, Any] = {name: json.dumps({**document, **changes}).encode()}
        return replace(self.files, **changed)


def _lock(audit: Mapping[str, Any], packs: tuple[StandardPack, ...], parts: Parts) -> bytes:
    """Return the serialised lock with exactly the controls the audit sees as applicable."""
    entries = [*audit["controls"], *audit["practices"]]
    applicable = {row["control_id"] for row in entries if row["applicability"] == "applicable"}
    intent = ProjectIntent.build(
        risk_class="production",
        regulatory_classes=(),
        target_maturity="production",
        requirements=tuple(
            RequirementBinding.build(cast(RequirementCategory, category), ("explicit",))
            for category in sorted(REQUIRED_INTENT_CATEGORIES)
        ),
    )
    store = trust_store("trusted-key")
    now = "2026-07-15T12:00:00Z"
    facts = {
        "repository": audit["repository"],
        "kind": audit["kind"],
        "repository_profile_sha256": audit["inputs"]["repository_profile_sha256"],
        "registry_sha256": audit["inputs"]["registry_sha256"],
    }
    lock = EffectiveProfileLock.build(
        profile=ProjectProfile.build(
            profile_id="demo",
            intent=intent,
            packs=tuple(
                PackSelection.build(
                    pack_id=pack.pack_id,
                    version=pack.version,
                    source_digest=pack.source_digest,
                    pack_digest=pack.pack_digest,
                    trusted_key_ids=(pack.signature.key_id,),
                )
                for pack in packs
            ),
            variables=(),
            assignments=(),
            applicability=(),
            overlays=(),
            waivers=(),
            created_by="profile-owner",
            created_at=now,
        ),
        packs=packs,
        verifications=tuple(
            PackVerification.build(pack=pack, trust_store=store, verified_at=now) for pack in packs
        ),
        adapters=parts.locked_tools,
        variables=(),
        controls=tuple(
            EffectiveControl.build(
                source_pack=pack,
                control=control,
                applicable=control.control_id in applicable,
                applicability_rationale="as the audit sees it",
                target_level=control.target_level,
                mode=control.mode,
                active_waiver_ids=("waiver",) if control.control_id in parts.waived else (),
                missing_adapter_ids=(
                    ("rigor-scan",) if control.control_id in parts.missing_adapters else ()
                ),
                risk_acceptance_waiver_ids=(
                    ("accepted",) if control.control_id in parts.accepted else ()
                ),
            )
            for pack in packs
            for control in pack.controls
        ),
        warnings=(),
        trust_store=store,
        toolchain_digest="9" * 64,
        resolved_at=now,
        repository_facts=(
            None if parts.facts is None else LockedRepository(**{**facts, **parts.facts})
        ),
    )
    return json.dumps(lock.to_dict()).encode()


def build_release(root: Path, parts: Parts | None = None) -> Release:
    """Commit and audit one release, tag it when asked, and return the files an export reads."""
    parts = parts or Parts()
    repository = GitRepository.create(root)
    sources = {**SOURCES, **parts.sources}
    sources[CLAIMS] = json.dumps(
        {"schema_version": "rigor.release.claims.v1", "claims": parts.claims}
    )
    if parts.standards is not None:
        sources[STANDARDS] = json.dumps({"standards": parts.standards})
    for name, text in sources.items():
        repository.write_text(name, text)
    revision = repository.commit()
    if parts.tag is not None:
        repository.git_command("tag", "--annotate", "--message", "release", parts.tag)
    tree = read_committed_tree(GitRunner(), parts.name, root, RepoKind.FLAGSHIP)
    profile_data = json.dumps(profile(**{"repository": parts.name, **parts.profile})).encode()
    claimed = None if parts.standards is None else sources[STANDARDS].encode()
    tools = (
        None if parts.audited_tools is None else render_adapter_locks(parts.audited_tools).encode()
    )
    raw = [compile_pack(name, document=REGISTRY) for name in ("core", "domain", "practices")]
    audit = audit_standards(
        StandardsInputs(
            tier0=tier0_result_for(
                revision,
                parts.cells,
                parts.name,
                unjudged=parts.unjudged,
                languages=parts.languages,
            ),
            tree=tree,
            registry_data=registry_bytes(REGISTRY),
            registry_sha256=registry_sha256(REGISTRY),
            packs=raw,
            profile=parse_repository_profile(
                json.loads(profile_data),
                kinds=repository_kinds(
                    parse_registry(
                        registry_bytes(REGISTRY), expected_sha256=registry_sha256(REGISTRY)
                    )
                ),
            ),
            profile_sha256=hashlib.sha256(profile_data).hexdigest(),
            trust_store=trust_store("trusted-key"),
            decision_digests=frozenset(),
            dry_run=True,
            audited_at=datetime.now(UTC),
            claims=None if claimed is None else StandardsClaims(claimed, True, {}),
            assessments=None
            if tools is None
            else StandardsAssessments((), adapter_locks_data=tools),
        )
    )
    captured = {"repository": REPOSITORY, "revision": revision}
    job = {"name": "quality", "conclusion": "success", "url": JOB_URL}
    run = {"id": 7, "workflow": WORKFLOW, "event": "push", "jobs": [job]}
    files = ReleaseFiles(
        audit=json.dumps(audit).encode(),
        lock=_lock(audit, tuple(StandardPack.from_dict(item) for item in raw), parts),
        jobs=json.dumps(
            {"schema_version": "rigor.github.jobs.v1", **captured, "runs": [run]}
        ).encode(),
        snapshot=json.dumps(
            {
                "schema_version": "rigor.tier0.snapshot.v2",
                **captured,
                "remote": {"present": True, "visibility": "public"},
                "pypi_published": False,
            }
        ).encode(),
        profile=profile_data,
        registry=registry_bytes(REGISTRY),
        receipts=(b'{"b": 1, "a": 2}',),
        standards_profile=claimed,
    )
    return Release(repository, tree, files)
