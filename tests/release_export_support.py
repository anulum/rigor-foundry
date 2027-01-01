# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a real release for the export tests
"""Build a committed, tagged and audited release with every file an export reads."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from repository_audit_git_repository import GitRepository
from signing_fixtures import trust_store
from standards_support import (
    compile_pack,
    parsed_profile,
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
from rigor_foundry.hybrid_envelope import hybrid_dsse_message
from rigor_foundry.jcs import canonical_json_bytes, jcs_sha256
from rigor_foundry.language_capabilities import LanguageName
from rigor_foundry.locked_repository import LockedRepository
from rigor_foundry.plan_admission import MEDIA_TYPE, ML_DSA_CONTEXT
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
from rigor_foundry.standards_assessment import render_adapter_locks
from rigor_foundry.standards_audit import (
    StandardsAssessments,
    StandardsClaims,
    StandardsInputs,
    audit_standards,
)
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
    with_merge: bool = False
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


def _b64(raw: bytes) -> str:
    """Encode one key, payload or signature."""
    return base64.b64encode(raw).decode("ascii")


@dataclass
class Completion:
    """One work item and its evidence under a fresh service pair."""

    definition: dict[str, Any]
    statement: dict[str, Any]
    register: dict[str, Any]
    ed: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate, repr=False)
    ml: MLDSA65PrivateKey = field(default_factory=MLDSA65PrivateKey.generate, repr=False)

    def public_bundle(self) -> dict[str, Any]:
        """Return only the public keys of this test service."""
        return {
            "schema": "gotm-key-bundle.v1",
            "role": "uwg_service",
            "epoch": 4,
            "algs": ["ed25519", "ml-dsa-65"],
            "pubkeys": {
                "ed25519": _b64(self.ed.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
                "ml-dsa-65": _b64(
                    self.ml.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                ),
            },
        }

    def bind_review(self) -> None:
        """Recompute the pin of the definition, then the final review of that candidate."""
        definition = dict(self.definition)
        definition.pop("definition_sha256", None)
        pin = jcs_sha256(definition)
        self.definition["definition_sha256"] = pin
        review = self.statement["predicate"]["reviews"][0]
        record = {
            "definition_sha256": pin,
            "candidate_bundle_sha256": self.statement["subject"][0]["digest"]["sha256"],
            "disposition": review["disposition"],
            "qualification": review.get("qualification"),
            "transcripts": review["transcripts"],
        }
        review["review_record_sha256"] = jcs_sha256(record)

    def signed(self, payload: bytes | None = None) -> dict[str, Any]:
        """Sign the chosen bytes with real keys, including for a non-canonical example."""
        if payload is None:
            payload = canonical_json_bytes(self.statement)
        stem = f"gotm:key:uwg_service:e4:{jcs_sha256(self.public_bundle())}"
        message = hybrid_dsse_message(stem, MEDIA_TYPE, payload)
        halves = (
            ("ed25519", self.ed.sign(message)),
            ("ml-dsa-65", self.ml.sign(message, context=ML_DSA_CONTEXT)),
        )
        return {
            "schema_version": "completion_receipt.v1",
            "statement": self.statement,
            "dsse_envelope": {
                "payloadType": MEDIA_TYPE,
                "payload": _b64(payload),
                "signatures": [
                    {"keyid": f"{stem}:{alg}", "algorithm": alg, "sig": _b64(sig)}
                    for alg, sig in halves
                ],
            },
        }

    def inputs(self) -> dict[str, Any]:
        """Give the four arguments that carry completion evidence."""
        return {
            "receipts": (canonical_json_bytes(self.signed()),),
            "definitions": (canonical_json_bytes(self.definition),),
            "service_key": canonical_json_bytes(self.public_bundle()),
            "repositories": canonical_json_bytes(self.register),
        }


def registration(key: str, remote: str | None) -> dict[str, Any]:
    """Describe a Git repository, including one that has no remote."""
    return {
        "repo_key": key,
        "display_name": key.upper(),
        "owner_group": "DEMO",
        "monorepo_relpath": f"projects/{key}",
        "kind": "code_repo",
        "has_git": True,
        "remote": remote,
        "access_tier": "internal_standard",
        "deployable_and_sellable": False,
        "licence_baseline": "Apache-2.0",
        "hybrid_licensing_reserved": True,
        "untracked_todo_paths": [],
        "outward_formats": ["json"],
        "applicability": {"applicability_status": "not_applicable", "data_categories": ["none"]},
    }


def completion(repository: GitRepository, revision: str, *, item: str = "TEST-1") -> Completion:
    """Make a review, a definition and a work record of a real non-root commit."""
    name = "demo-repo"
    base, base_tree, tree = repository.git_command(
        "rev-parse", f"{revision}^", f"{revision}^^{{tree}}", f"{revision}^{{tree}}"
    ).stdout.splitlines()
    definition = {
        "schema_version": "work_item.v1",
        "id": item,
        "kind": "code",
        "target_kind": "code_repo",
        "claimable": True,
        "title": "Read a signed report",
        "outcome": "The reader accepts the report and checks its version.",
        "owner_group": "DEMO",
        "lane": "DEMO",
        "class": "feature",
        "permanence": "reversible",
        "lane_policy": "standard",
        "repositories": [name],
        "acceptance": [
            {"gate_id": "version", "kind": "command", "required_verification": "verified_exact"}
        ],
        "edges": [],
        "requires": {"estimate_hours": 1, "isolation": "shared", "resource_class": "light"},
        "intake": {"source": "request", "evidence_level": "A", "record_ref": "request:11"},
    }
    row = {
        "repository": name,
        "base": base,
        "canonical_base": base,
        "base_tree": base_tree,
        "tree": tree,
        "commit": revision,
        "trailers": ["Reviewed: yes"],
    }
    reviewer = {"provider": "review", "model_id": "reader", "session_id": "session-1"}
    author = {"provider": "build", "model_id": "builder", "session_id": "session-2"}
    landing = {"provider": "land", "model_id": "lander", "session_id": "session-3"}
    predicate = {
        "item_id": item,
        "work": [row],
        "gates": [{"gate_id": "version", "status": "pass"}],
        "reviews": [
            {
                "seat": "reviewer",
                "vendor": "review",
                "transcripts": [reviewer],
                "disposition": "verified_exact",
                "qualification": None,
            }
        ],
        "segments": [
            {
                "seat": "author",
                "vendor": "build",
                "host": "local",
                "transcripts": [author],
                "started_at_utc": "2026-12-30T09:00:00Z",
                "ended_at_utc": "2026-12-30T09:30:00Z",
                "ended_by": "submitted",
            }
        ],
        "landing": {
            "lander_seat": "lander",
            "landed_at_utc": "2026-12-30T10:00:00.123456Z",
            "remote_sync_status": "local_only",
            "scratch_reaped_bytes_remaining": 0,
            "transcripts": [landing],
        },
        "event_chain_head": sha256("event head"),
        "artifacts": [],
        "publications": [],
        "delivery": None,
    }
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://anulum.li/schemas/ordinantia/completion_receipt/v1",
        "subject": [{"name": item, "digest": {"sha256": sha256(f"bundle for {revision}")}}],
        "predicate": predicate,
    }
    register = {
        "registry": "repositories",
        "schema_version": "1.0",
        "repositories": [registration(name, f"https://github.com/{REPOSITORY}.git")],
    }
    case = Completion(definition, statement, register)
    case.bind_review()
    return case


def second_item(case: Completion) -> Completion:
    """Make a second item under the same key, with its own review."""
    item = replace(case, definition=deepcopy(case.definition), statement=deepcopy(case.statement))
    item.definition["id"] = "TEST-2"
    item.statement["predicate"]["item_id"] = "TEST-2"
    item.statement["subject"][0]["name"] = "TEST-2"
    item.bind_review()
    return item


def release_arguments(release: Release, folder: Path) -> list[str]:
    """Write the files of a release and return the arguments of the command."""
    folder.mkdir()
    arguments = ["release-export", "--root", str(release.tree.path), "--claims", CLAIMS]
    for name in (
        "audit",
        "lock",
        "jobs",
        "snapshot",
        "profile",
        "registry",
        "standards_profile",
        "service_key",
        "repositories",
    ):
        data = getattr(release.files, name)
        if data is not None:
            (folder / name).write_bytes(data)
            arguments += [f"--{name.replace('_', '-')}", str(folder / name)]
    for name, files in (
        ("receipt", release.files.receipts),
        ("definition", release.files.definitions),
    ):
        for index, raw in enumerate(files):
            path = folder / f"{name}-{index}"
            path.write_bytes(raw)
            arguments += [f"--{name}", str(path)]
    return arguments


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
    repository.git_command("commit", "--allow-empty", "-m", "test: establish the base of the work")
    sources = {**SOURCES, **parts.sources}
    sources[CLAIMS] = json.dumps(
        {"schema_version": "rigor.release.claims.v1", "claims": parts.claims}
    )
    if parts.standards is not None:
        sources[STANDARDS] = json.dumps({"standards": parts.standards})
    for name, text in sources.items():
        repository.write_text(name, text)
    revision = repository.commit()
    if parts.with_merge:
        side = repository.git_command(
            "commit-tree", "HEAD^^{tree}", "-p", "HEAD^", "-m", "test: a second parent"
        ).stdout.strip()
        repository.git_command("merge", "--no-ff", "--no-edit", side)
        repository.git_command("commit", "--allow-empty", "-m", "test: work after the merge")
        revision = repository.git_command("rev-parse", "HEAD").stdout.strip()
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
            profile=parsed_profile(json.loads(profile_data), REGISTRY),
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
        standards_profile=claimed,
        **completion(repository, revision).inputs(),
    )
    return Release(repository, tree, files)
