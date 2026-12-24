# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — profile lock CLI
"""Write the effective profile lock of a repository from files."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from .cra_protocol import json_text
from .cra_sbom import read_import_file
from .effective_profile import EffectiveProfileLock
from .profile_locking import LockFiles, lock_profile
from .safe_output import write_new_output
from .standards_registry import PINNED_REGISTRY_SHA256
from .tier0_repository import RepoKind

MAX_INPUT_BYTES: Final = 64 * 1024 * 1024


def _read(path: Path, label: str) -> bytes:
    """Return one input file's exact bytes."""
    return read_import_file(path, maximum_bytes=MAX_INPUT_BYTES, label=label)[0]


def _summary(lock: EffectiveProfileLock, path: Path, *, dry_run: bool) -> dict[str, object]:
    """Return what the operator has to see about a new lock."""
    applied = [item for item in lock.controls if item.applicable]
    missing = Counter(name for item in applied for name in item.missing_adapter_ids)
    return {
        "lock": str(path),
        "lock_digest": lock.lock_digest,
        "dry_run": dry_run,
        "controls": len(lock.controls),
        "applicable": len(applied),
        "missing_adapters": dict(missing),
        "warnings": [item.to_dict() for item in lock.warnings],
    }


def _profile_lock_command(args: argparse.Namespace) -> int:
    """Resolve the lock and create its file, or print what contradicts it."""
    if args.registry_sha256 != PINNED_REGISTRY_SHA256 and not args.dry_run:
        raise ValueError("a registry other than the pinned one is admitted only in a dry run")
    now = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    resolution = lock_profile(
        LockFiles(
            project_profile=_read(args.project_profile, "project profile"),
            repository_profile=_read(args.repository_profile, "repository profile"),
            registry=_read(args.registry, "standards registry"),
            packs=tuple(_read(path, "standard pack") for path in args.pack),
            trust_store=_read(args.trust_store, "trust store"),
            toolchain=_read(args.toolchain, "toolchain file"),
            adapters=(
                None if args.adapter_locks is None else _read(args.adapter_locks, "adapter locks")
            ),
            decisions=tuple(_read(path, "owner decision") for path in args.owner_decision),
        ),
        kind=args.kind,
        registry_sha256=args.registry_sha256,
        dry_run=args.dry_run,
        resolved_at=now,
    )
    if resolution.lock is None:
        found = [item.to_dict() for item in resolution.contradictions]
        print(json_text({"lock": None, "contradictions": found}), end="")
        return 1
    write_new_output(args.out, json_text(resolution.lock.to_dict()))
    print(json_text(_summary(resolution.lock, args.out, dry_run=args.dry_run)), end="")
    return 0


def add_profile_lock_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the command that makes a profile lock."""
    parser = subparsers.add_parser(
        "profile-lock",
        help=(
            "Resolve the profile lock of a repository from its project profile, its "
            "standards profile, the registry and the signed packs."
        ),
    )
    parser.add_argument("--project-profile", type=Path, required=True)
    parser.add_argument("--repository-profile", type=Path, required=True)
    parser.add_argument("--kind", choices=[kind.value for kind in RepoKind], default="flagship")
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--registry-sha256", default=PINNED_REGISTRY_SHA256)
    parser.add_argument("--pack", type=Path, action="append", required=True)
    parser.add_argument("--trust-store", type=Path, required=True)
    parser.add_argument("--owner-decision", type=Path, action="append", default=[])
    parser.add_argument(
        "--adapter-locks",
        type=Path,
        help="The locked adapters; without them every adapter a control needs is missing.",
    )
    parser.add_argument(
        "--toolchain",
        type=Path,
        required=True,
        help="The file that pins the project's tools; the lock holds its SHA-256.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Admit dry-run packs and a registry other than the pinned one.",
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.set_defaults(handler=_profile_lock_command)
