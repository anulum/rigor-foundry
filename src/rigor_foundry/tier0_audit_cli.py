# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the tier0-audit command
"""Register ``rigor tier0-audit``: one repository against the pinned Tier 0 v2 profile."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Final

from .cli_parsers import SubParsers
from .cra_sbom import read_import_file
from .git_provenance import GitRunner, GitTrustPolicy
from .jcs import load_json_document
from .safe_output import write_new_output
from .settings_snapshot import SnapshotSource, Tier0AuditError, parse_snapshot_source
from .standards_applicability import stated_sale_trigger
from .tier0_audit import audit_repository, decision_digests, parse_snapshot_facts
from .tier0_baseline import Tier0Comparison, compare_with_baseline, parse_tier0_baseline
from .tier0_profile import PINNED_PROFILE_SHA256, Tier0Profile, parse_tier0_profile
from .tier0_repository import CommittedTree, RemoteFacts, RepoKind, read_committed_tree
from .tier0_result import Tier0Result
from .tier0_row_exceptions import decision_row_exceptions
from .tier0_sarif import ProfileAnchor, profile_anchor, render_tier0_sarif, tier0_sarif

MAX_PROFILE_BYTES: Final = 4 * 1024 * 1024
MAX_SNAPSHOT_BYTES: Final = 1024 * 1024
MAX_DECISION_BYTES: Final = 1024 * 1024
MAX_BASELINE_BYTES: Final = 1024 * 1024


# The pattern and the refusal below name the tag; REUSE must not read them as this file's licence.
# REUSE-IgnoreStart
_LICENCE_LINE: Final = re.compile(
    r"^#?[^\S\n]*SPDX-License-Identifier:\s*(\S(?:.*\S)?)[^\S\n]*$", re.MULTILINE
)
# REUSE-IgnoreEnd


def _profile_licence(profile: Path) -> str:
    """Return the licence the profile's REUSE ``.license`` file names, or refuse."""
    sidecar = profile.with_name(profile.name + ".license")
    if not sidecar.is_file():
        raise Tier0AuditError(f"--sarif-profile-text needs the profile's licence file {sidecar}")
    text = read_import_file(sidecar, maximum_bytes=MAX_DECISION_BYTES, label="profile licence")[0]
    match = _LICENCE_LINE.search(text.decode("utf-8", errors="replace"))
    if match is None:
        # REUSE-IgnoreStart
        raise Tier0AuditError(f"{sidecar} names no SPDX-License-Identifier")
        # REUSE-IgnoreEnd
    return match.group(1)


def _committed_profile(
    committed: CommittedTree, repository: Path, profile: Path, profile_bytes: bytes
) -> ProfileAnchor | None:
    """Return the anchor of the profile when the audited revision commits these exact bytes."""
    try:
        relative = profile.resolve().relative_to(repository.resolve()).as_posix()
    except ValueError:
        return None
    text = profile_bytes.decode("utf-8")
    return profile_anchor(relative, text) if committed.show(relative) == text else None


@dataclass(frozen=True)
class Tier0Run:
    """One Tier 0 audit run from command-line inputs: its profile, tree, result and remote facts."""

    profile: Tier0Profile
    profile_bytes: bytes
    committed: CommittedTree
    result: Tier0Result
    remote: RemoteFacts


def add_tier0_input_arguments(parser: argparse.ArgumentParser) -> None:
    """Register the inputs of one Tier 0 audit on a command's parser."""
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--profile-sha256", default=PINNED_PROFILE_SHA256)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--name")
    parser.add_argument(
        "--kind",
        choices=[kind.value for kind in RepoKind],
        help=(
            "The repository's place in the audit. Without it the audit takes flagship, and "
            "the result says that nobody stated the kind."
        ),
    )
    parser.add_argument("--revision")
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--decision-record", type=Path, action="append", default=[])
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--allowed-signers", type=Path)
    parser.add_argument(
        "--repository-profile",
        type=Path,
        help=(
            "The repository's profile; its deployable_and_sellable decides whether the row "
            "about the handling of vulnerabilities for sold software (P13) applies."
        ),
    )


def tier0_run(
    args: argparse.Namespace, git_policy: Callable[[argparse.Namespace], GitTrustPolicy]
) -> Tier0Run:
    """Audit the repository the Tier 0 inputs name and return the run.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments holding the inputs :func:`add_tier0_input_arguments` registers.
    git_policy : Callable[[argparse.Namespace], GitTrustPolicy]
        Builds the Git trust policy from the same arguments.

    Returns
    -------
    Tier0Run
        The parsed profile and its bytes, the committed tree and the result.

    Raises
    ------
    Tier0AuditError
        When the evidence root is no directory, or the snapshot names another
        commit than the audited one. A malformed input and the profile of another
        repository are refused too, by the readers of these files.
    """
    profile_bytes, _profile_digest = read_import_file(
        args.profile, maximum_bytes=MAX_PROFILE_BYTES, label="Tier 0 profile"
    )
    profile = parse_tier0_profile(profile_bytes, expected_sha256=args.profile_sha256)
    remote, published = RemoteFacts(), None
    source: SnapshotSource | None = None
    inputs: dict[str, str] = {}
    if args.snapshot is not None:
        payload, digest = read_import_file(
            args.snapshot, maximum_bytes=MAX_SNAPSHOT_BYTES, label="stored snapshot"
        )
        document = load_json_document(payload, label="stored snapshot")
        remote, published = parse_snapshot_facts(document)
        source = parse_snapshot_source(document)
        inputs["snapshot"] = digest
    records = [
        (
            path.name,
            read_import_file(path, maximum_bytes=MAX_DECISION_BYTES, label="decision record")[0],
        )
        for path in args.decision_record
    ]
    if args.allowed_signers is not None:
        inputs["allowed-signers"] = read_import_file(
            args.allowed_signers, maximum_bytes=MAX_DECISION_BYTES, label="allowed signers"
        )[1]
    if args.evidence_root is not None and not args.evidence_root.is_dir():
        raise Tier0AuditError(f"evidence root {args.evidence_root} is not a directory")
    runner = GitRunner(git_policy(args))
    with runner.series():
        committed = read_committed_tree(
            runner,
            args.name or Path(args.repository).resolve().name,
            args.repository,
            RepoKind.FLAGSHIP if args.kind is None else RepoKind(args.kind),
            revision=args.revision,
        )
        if source is not None and source.revision != committed.revision:
            raise Tier0AuditError(
                f"the snapshot was captured for commit {source.revision}, "
                f"the audited commit is {committed.revision}"
            )
        sellable: bool | None = None
        if args.repository_profile is not None:
            payload, inputs["repository-profile"] = read_import_file(
                args.repository_profile,
                maximum_bytes=MAX_PROFILE_BYTES,
                label="repository profile",
            )
            sellable = stated_sale_trigger(
                load_json_document(payload, label="repository profile"), committed.name
            )
        result = audit_repository(
            profile,
            committed,
            remote=remote,
            pypi_published=published,
            decisions=decision_digests(records),
            row_exceptions=decision_row_exceptions(records),
            evidence_root=args.evidence_root,
            allowed_signers=args.allowed_signers.resolve()
            if args.allowed_signers is not None
            else None,
            deployable_and_sellable=sellable,
            kind_stated=args.kind is not None,
            input_digests=inputs,
        )
    return Tier0Run(profile, profile_bytes, committed, result, remote)


def _comparison(baseline: Path, result: Tier0Result) -> Tier0Comparison:
    """Compare the result with the stored one in the file ``baseline``."""
    payload = read_import_file(
        baseline, maximum_bytes=MAX_BASELINE_BYTES, label="stored baseline"
    )[0]
    return compare_with_baseline(
        parse_tier0_baseline(load_json_document(payload, label="stored baseline")), result
    )


def _run(
    args: argparse.Namespace, *, git_policy: Callable[[argparse.Namespace], GitTrustPolicy]
) -> int:
    """Audit the repository and print or write its ``rigor.tier0.v4`` result.

    With a baseline the comparison goes to standard error, and the status is 1 when
    the repository did not hold it.
    """
    run = tier0_run(args, git_policy)
    profile, profile_bytes, committed, result = (
        run.profile,
        run.profile_bytes,
        run.committed,
        run.result,
    )
    comparison = _comparison(args.baseline, result) if args.baseline is not None else None
    sarif_paths = ((args.sarif_out, False), (args.code_scanning_sarif_out, True))
    wanted = [(path, anchored_only) for path, anchored_only in sarif_paths if path is not None]
    licence = _profile_licence(args.profile) if wanted and args.sarif_profile_text else None
    anchor = (
        _committed_profile(committed, args.repository, args.profile, profile_bytes)
        if wanted
        else None
    )
    if args.out is None:
        print(result.to_json(), end="")
    else:
        write_new_output(args.out, result.to_json())
    for path, anchored_only in wanted:
        document = tier0_sarif(
            result,
            profile,
            anchor=anchor,
            profile_text_licence=licence,
            anchored_only=anchored_only,
        )
        write_new_output(path, render_tier0_sarif(document))
    if comparison is None:
        return 0
    print(comparison.report(), end="", file=sys.stderr)
    return 1 if comparison.failures else 0


def add_tier0_audit_command(
    subparsers: SubParsers,
    add_git_arguments: Callable[[argparse.ArgumentParser], None],
    git_policy: Callable[[argparse.Namespace], GitTrustPolicy],
) -> None:
    """Register the Tier 0 v2 repository audit with the shared Git controls."""
    parser = subparsers.add_parser(
        "tier0-audit",
        help=(
            "Audit one repository against the pinned repository profile; mirror and PyPI "
            "facts come from a captured snapshot, never from the network."
        ),
    )
    add_tier0_input_arguments(parser)
    parser.add_argument(
        "--baseline",
        type=Path,
        help=(
            "Compare the run with this earlier result of the repository and end with status 1 "
            "when a met row is lost or the number of open rows rose."
        ),
    )
    parser.add_argument("--out", type=Path)
    parser.add_argument("--sarif-out", type=Path)
    parser.add_argument("--code-scanning-sarif-out", type=Path)
    parser.add_argument(
        "--sarif-profile-text",
        action="store_true",
        help=(
            "Copy the profile's practice and marker text into the SARIF rules, naming the "
            "licence its REUSE .license file declares."
        ),
    )
    add_git_arguments(parser)
    parser.set_defaults(handler=partial(_run, git_policy=git_policy))
