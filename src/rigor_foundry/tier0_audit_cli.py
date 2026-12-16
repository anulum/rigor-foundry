# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the tier0-audit command
"""Register ``rigor tier0-audit``: one repository against the pinned Tier 0 v2 profile."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Final

from .cra_sbom import read_import_file
from .git_provenance import GitRunner, GitTrustPolicy
from .jcs import load_json_document
from .safe_output import write_new_output
from .tier0_audit import Tier0AuditError, audit_repository, decision_digests, parse_snapshot_facts
from .tier0_profile import PINNED_PROFILE_SHA256, parse_tier0_profile
from .tier0_repository import RemoteFacts, RepoKind, read_committed_tree

MAX_PROFILE_BYTES: Final = 4 * 1024 * 1024
MAX_SNAPSHOT_BYTES: Final = 1024 * 1024
MAX_DECISION_BYTES: Final = 1024 * 1024


def _run(
    args: argparse.Namespace, *, git_policy: Callable[[argparse.Namespace], GitTrustPolicy]
) -> int:
    """Audit the repository and print or write its ``rigor.tier0.v1`` result."""
    profile_bytes, _profile_digest = read_import_file(
        args.profile, maximum_bytes=MAX_PROFILE_BYTES, label="Tier 0 profile"
    )
    profile = parse_tier0_profile(profile_bytes, expected_sha256=args.profile_sha256)
    remote, published = RemoteFacts(), False
    inputs: dict[str, str] = {}
    if args.snapshot is not None:
        payload, digest = read_import_file(
            args.snapshot, maximum_bytes=MAX_SNAPSHOT_BYTES, label="Tier 0 snapshot"
        )
        remote, published = parse_snapshot_facts(
            load_json_document(payload, label="Tier 0 snapshot")
        )
        inputs["snapshot"] = digest
    records = [
        (
            path.name,
            read_import_file(path, maximum_bytes=MAX_DECISION_BYTES, label="decision record")[0],
        )
        for path in args.decision_record
    ]
    if args.evidence_root is not None and not args.evidence_root.is_dir():
        raise Tier0AuditError(f"evidence root {args.evidence_root} is not a directory")
    committed = read_committed_tree(
        GitRunner(git_policy(args)),
        args.name or Path(args.repository).resolve().name,
        args.repository,
        RepoKind(args.kind),
        revision=args.revision,
    )
    result = audit_repository(
        profile,
        committed,
        remote=remote,
        pypi_published=published,
        decisions=decision_digests(records),
        evidence_root=args.evidence_root,
        input_digests=inputs,
    )
    if args.out is None:
        print(result.to_json(), end="")
    else:
        write_new_output(args.out, result.to_json())
    return 0


def add_tier0_audit_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    add_git_arguments: Callable[[argparse.ArgumentParser], None],
    git_policy: Callable[[argparse.Namespace], GitTrustPolicy],
) -> None:
    """Register the Tier 0 v2 repository audit with the shared Git controls."""
    parser = subparsers.add_parser(
        "tier0-audit",
        help=(
            "Audit one repository against the pinned Tier 0 v2 profile; mirror and PyPI "
            "facts come from a captured snapshot, never from the network."
        ),
    )
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--profile-sha256", default=PINNED_PROFILE_SHA256)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--name")
    parser.add_argument("--kind", choices=[kind.value for kind in RepoKind], default="flagship")
    parser.add_argument("--revision")
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--decision-record", type=Path, action="append", default=[])
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--out", type=Path)
    add_git_arguments(parser)
    parser.set_defaults(handler=partial(_run, git_policy=git_policy))
