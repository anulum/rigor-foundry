# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the profile lock command
"""Make locks from real files with the command, and give one to the release export."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, cast

import pytest
from release_export_support import CLAIMS, REGISTRY, Release, build_release
from signing_fixtures import trust_store
from standards_support import (
    DECISION_SHA256,
    DECISION_TEXT,
    DRY_RUN_VERSION,
    compile_pack,
    profile,
    registry_bytes,
    registry_sha256,
)

from rigor_foundry.cli import main
from rigor_foundry.effective_profile import AdapterLock, EffectiveProfileLock
from rigor_foundry.profile_locking import LockFiles, lock_profile
from rigor_foundry.project_profile import (
    REQUIRED_INTENT_CATEGORIES,
    PackSelection,
    ProjectIntent,
    ProjectProfile,
    RequirementBinding,
    RequirementCategory,
)
from rigor_foundry.release_export import export_release
from rigor_foundry.standard_pack import StandardPack
from rigor_foundry.standards_registry import PINNED_REGISTRY_SHA256

NOW = "2026-07-15T12:00:00Z"
PACKS = ("core", "domain", "practices")
REGISTRY_PIN = registry_sha256(REGISTRY)


def _project(packs: list[dict[str, Any]]) -> ProjectProfile:
    """Return a project profile that selects exactly these packs."""
    selected = [StandardPack.from_dict(item) for item in packs]
    return ProjectProfile.build(
        profile_id="demo",
        intent=ProjectIntent.build(
            risk_class="production",
            regulatory_classes=(),
            target_maturity="production",
            requirements=tuple(
                RequirementBinding.build(cast(RequirementCategory, category), ("explicit",))
                for category in sorted(REQUIRED_INTENT_CATEGORIES)
            ),
        ),
        packs=tuple(
            PackSelection.build(
                pack_id=pack.pack_id,
                version=pack.version,
                source_digest=pack.source_digest,
                pack_digest=pack.pack_digest,
                trusted_key_ids=(pack.signature.key_id,),
            )
            for pack in selected
        ),
        variables=(),
        assignments=(),
        applicability=(),
        overlays=(),
        waivers=(),
        created_by="profile-owner",
        created_at=NOW,
    )


def _adapters(**changes: str) -> bytes:
    """Return the lock of the one tool that the test registry asks for."""
    lock = AdapterLock.build(
        adapter_id="rigor-scan",
        version="1.0.0",
        executable_digest="5" * 64,
        config_digest="6" * 64,
        command_digest="7" * 64,
        environment_digest="8" * 64,
        domains=("application-security",),
    )
    document = {"schema_version": "rigor.standards.adapter-locks.v1", "adapters": [lock.to_dict()]}
    return json.dumps({**document, **changes}).encode()


def _files(packs: list[dict[str, Any]] | None = None, **facts: Any) -> LockFiles:
    """Return the files of a lock, with some facts of the repository changed."""
    packs = packs or [compile_pack(name, document=REGISTRY) for name in PACKS]
    return LockFiles(
        project_profile=json.dumps(_project(packs).to_dict()).encode(),
        repository_profile=json.dumps(profile(**facts)).encode(),
        registry=registry_bytes(REGISTRY),
        packs=tuple(json.dumps(item).encode() for item in packs),
        trust_store=json.dumps(trust_store("trusted-key").to_dict()).encode(),
        toolchain=b"[[packages]]\n",
        adapters=_adapters(),
    )


@dataclass(frozen=True)
class Command:
    """The command's arguments for some files in a folder."""

    folder: Path
    files: LockFiles
    options: tuple[str, ...] = ("--dry-run", "--registry-sha256", REGISTRY_PIN)
    out: str = "lock.json"
    extra: tuple[str, ...] = field(default=())

    def run(self) -> int:
        """Write the files and run the command."""
        arguments = ["profile-lock", "--out", str(self.folder / self.out)]
        named = {
            "project-profile": self.files.project_profile,
            "repository-profile": self.files.repository_profile,
            "registry": self.files.registry,
            "trust-store": self.files.trust_store,
            "toolchain": self.files.toolchain,
        }
        if self.files.adapters is not None:
            named["adapter-locks"] = self.files.adapters
        listed = [
            *((name, data) for name, data in named.items()),
            *(("pack", data) for data in self.files.packs),
            *(("owner-decision", data) for data in self.files.decisions),
        ]
        for number, (name, data) in enumerate(listed):
            path = self.folder / f"{number}-{name}"
            path.write_bytes(data)
            arguments += [f"--{name}", str(path)]
        return main([*arguments, *self.options, *self.extra])


def test_the_command_writes_a_lock_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The file is a lock with the repository's facts, and an existing one stays."""
    files = _files()
    command = Command(tmp_path, files)
    assert command.run() == 0
    out = tmp_path / "lock.json"
    lock = EffectiveProfileLock.from_dict(json.loads(out.read_bytes()))
    assert lock.repository_facts is not None
    assert lock.repository_facts.to_dict() == {
        "repository": "demo",
        "kind": "flagship",
        "repository_profile_sha256": hashlib.sha256(files.repository_profile).hexdigest(),
        "registry_sha256": REGISTRY_PIN,
    }
    assert lock.toolchain_digest == hashlib.sha256(files.toolchain).hexdigest()
    applied = sum(item.applicable for item in lock.controls)
    assert json.loads(capsys.readouterr().out) == {
        "lock": str(out),
        "lock_digest": lock.lock_digest,
        "dry_run": True,
        "controls": 11,
        "applicable": applied,
        "missing_adapters": {},
        "warnings": [],
    }
    assert 0 < applied < 11
    before = out.read_bytes()
    assert command.run() == 2
    assert out.read_bytes() == before


@pytest.mark.parametrize("kind", ["flagship", "member", "profile"])
def test_the_lock_names_the_kind(tmp_path: Path, kind: str) -> None:
    """The kinds are those of the audits, and the export compares the value."""
    assert Command(tmp_path, _files(), extra=("--kind", kind)).run() == 0
    lock = EffectiveProfileLock.from_dict(json.loads((tmp_path / "lock.json").read_bytes()))
    assert lock.repository_facts is not None
    assert lock.repository_facts.kind == kind


def test_missing_tools_are_counted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Without adapter locks the lock exists and names what it lacks."""
    assert Command(tmp_path, replace(_files(), adapters=None)).run() == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["missing_adapters"] == {"rigor-scan": summary["applicable"]}


def test_a_contradiction_leaves_no_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An open fact is answered in the profile, not by the command."""
    assert Command(tmp_path, _files(deployable_and_sellable=None)).run() == 1
    shown = json.loads(capsys.readouterr().out)
    assert shown["lock"] is None
    assert [(item["code"], item["subject"]) for item in shown["contradictions"]] == [
        ("unknown-applicability", "core/market-law")
    ]
    assert not (tmp_path / "lock.json").exists()


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (("--registry-sha256", REGISTRY_PIN), "other than the pinned one is admitted only"),
        ((), f"not the pinned {PINNED_REGISTRY_SHA256}"),
        (("--dry-run",), f"not the pinned {PINNED_REGISTRY_SHA256}"),
    ],
)
def test_another_registry_needs_its_digest_and_a_dry_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], options: tuple[str, ...], message: str
) -> None:
    """The pinned registry is the default, and nothing else is taken for it."""
    assert Command(tmp_path, _files(), options=options).run() == 2
    assert message in capsys.readouterr().err
    assert not (tmp_path / "lock.json").exists()


def _lock(files: LockFiles, *, dry_run: bool = False) -> EffectiveProfileLock | None:
    """Return the lock of some files, for the test registry."""
    return lock_profile(
        files, kind="flagship", registry_sha256=REGISTRY_PIN, dry_run=dry_run, resolved_at=NOW
    ).lock


def test_every_refused_pack_is_named() -> None:
    """Rehearsal packs need a dry run, and each pack is judged."""
    packs = [compile_pack(name, document=REGISTRY, version=DRY_RUN_VERSION) for name in PACKS]
    files = _files(packs)
    assert _lock(files, dry_run=True) is not None
    with pytest.raises(
        ValueError, match=r"^refused packs: core: a prerelease or dry-run pack"
    ) as no:
        _lock(files)
    assert all(
        f"{name}: a prerelease or dry-run pack is refused" in str(no.value) for name in PACKS
    )
    broken = replace(files, packs=(*files.packs, b"{}"))
    with pytest.raises(ValueError, match=r"^refused packs: \?: the pack does not parse"):
        _lock(broken, dry_run=True)


def test_a_licence_by_decision_needs_the_decision() -> None:
    """The record that a pack licence cites has to be among the files."""
    licence = f"LicenseRef-Demo (Decision record: sha256:{DECISION_SHA256})"
    packs = [compile_pack(name, document=REGISTRY, licence=licence) for name in PACKS]
    files = _files(packs)
    with pytest.raises(ValueError, match="which was not supplied"):
        _lock(files)
    assert _lock(replace(files, decisions=(DECISION_TEXT,))) is not None


def test_a_pack_that_the_profile_does_not_select_blocks_the_lock() -> None:
    """The packs of the profile and the files are the same set."""
    files = _files()
    core = json.dumps(_project([json.loads(files.packs[0])]).to_dict()).encode()
    found = lock_profile(
        replace(files, project_profile=core),
        kind="flagship",
        registry_sha256=REGISTRY_PIN,
        dry_run=False,
        resolved_at=NOW,
    )
    assert found.lock is None
    assert {(item.code, item.subject) for item in found.contradictions} == {
        ("unexpected-pack", "domain"),
        ("unexpected-pack", "practices"),
    }


def test_the_export_takes_the_lock_of_the_command(tmp_path: Path) -> None:
    """A release is exported with the lock that the command makes from the same files."""
    release: Release = build_release(tmp_path / "demo")
    folder = tmp_path / "files"
    folder.mkdir()
    files = replace(_files(), repository_profile=release.files.profile)
    assert Command(folder, files).run() == 0
    made = replace(release.files, lock=(folder / "lock.json").read_bytes())
    exported = export_release(release.tree, made, claims_path=CLAIMS)
    expected = export_release(release.tree, release.files, claims_path=CLAIMS)
    assert exported.claims == expected.claims
