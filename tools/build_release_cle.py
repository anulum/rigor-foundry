# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — write the lifecycle document of a release (ECMA-428 CLE)
"""Say for machines what ``SECURITY.md`` says about the support of releases.

Security reports are accepted for the latest release, and an earlier one gets no
backport. So a release carries a document of the Common Lifecycle Enumeration 1.0.0
with

- a ``released`` event for its version, at the time of its commit;
- when an earlier release tag is reachable from that commit, an ``endOfSupport`` event
  at the same time for every version below it, ``vers:semver/<X.Y.Z``.

The component is ``pkg:pypi/rigor-foundry``. The document is written only when it holds
against the published schema, which lies beside this tool; ``jsonschema`` from
``requirements/ci.txt`` checks it.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import re
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tools._repository import ROOT, run

SCHEMA = ROOT / "tools/schemas/cle-1.0.0.schema.json"
SCHEMA_SHA256 = "7023b8991005a2af6a4cc8b5eedae63d9c7646fca9dd2e225142a9e5fd6624f9"
PACKAGE = "rigor-foundry"
SUPPORT_ID = "latest-release"
SUPPORT = (
    "Security reports are accepted for the latest published release. An earlier release "
    "gets no backport, so its support ends on the day when its successor is released."
)
_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_REPOSITORY = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")


class CleError(ValueError):
    """The release cannot be described, or its document does not hold against the schema."""


def _key(version: str) -> tuple[int, ...]:
    """Return the numbers of a version, refusing every form but ``X.Y.Z``."""
    if _VERSION.fullmatch(version) is None:
        raise CleError(f"version {version!r} is not X.Y.Z")
    return tuple(map(int, version.split(".")))


def previous_release(version: str, tags: Sequence[str]) -> str | None:
    """Return the newest release below a version among the release tags.

    Parameters
    ----------
    version : str
        The released version, ``X.Y.Z``.
    tags : Sequence[str]
        The tags reachable from the release. ``vX.Y.Z`` is a release; every other tag is
        ignored.

    Returns
    -------
    str | None
        The highest version below ``version``, or ``None`` when there is none.
    """
    releases = (tag[1:] for tag in tags if tag.startswith("v") and _VERSION.fullmatch(tag[1:]))
    below = [release for release in releases if _key(release) < _key(version)]
    return max(below, key=_key, default=None)


def build_cle(
    version: str, previous: str | None, repository: str, moment: datetime
) -> dict[str, object]:
    """Return the lifecycle document of one release.

    Parameters
    ----------
    version : str
        The released version, ``X.Y.Z``.
    previous : str | None
        The newest earlier release, or ``None`` for the first one.
    repository : str
        The GitHub repository as ``owner/name``; its ``SECURITY.md`` states the policy.
    moment : datetime
        The time of the release commit, with its zone.

    Returns
    -------
    dict[str, object]
        The CLE 1.0.0 document, its events ordered by ``id``, newest first.

    Raises
    ------
    CleError
        The earlier release is not below the version, the repository is not
        ``owner/name``, or the time has no zone.

    Notes
    -----
    A version of another form than ``X.Y.Z`` is refused as well.
    """
    if _key(version) <= (_key(previous) if previous is not None else ()):
        raise CleError(f"the earlier release {previous} is not below {version}")
    if _REPOSITORY.fullmatch(repository) is None:
        raise CleError(f"repository {repository!r} is not owner/name")
    if moment.tzinfo is None:
        raise CleError("the release time has no time zone")
    when = moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    dated = {"effective": when, "published": when}
    events: list[dict[str, object]] = [
        {"id": 1, "type": "released", **dated, "version": version},
    ]
    if previous is not None:
        ended = {"versions": [{"range": f"vers:semver/<{version}"}], "supportId": SUPPORT_ID}
        events.insert(0, {"id": 2, "type": "endOfSupport", **dated, **ended})
    policy = f"https://github.com/{repository}/blob/main/SECURITY.md#supported-versions"
    return {
        "$schema": "https://tc54.org/schemas/cle/cle-1.0.0.schema.json",
        "identifier": f"pkg:pypi/{PACKAGE}",
        "updatedAt": when,
        "definitions": {"support": [{"id": SUPPORT_ID, "description": SUPPORT, "url": policy}]},
        "events": events,
    }


def check_cle(document: object, schema: bytes) -> None:
    """Hold a document against the published schema.

    Parameters
    ----------
    document : object
        The document.
    schema : bytes
        The bytes of the schema.

    Raises
    ------
    CleError
        The schema is not the pinned one, or the document does not hold against it.
    """
    if hashlib.sha256(schema).hexdigest() != SCHEMA_SHA256:
        raise CleError("the schema is not the published one")
    library: Any = importlib.import_module("jsonschema")
    validator = library.Draft202012Validator(
        json.loads(schema), format_checker=library.FormatChecker()
    )
    faults = [f"{fault.json_path}: {fault.message}" for fault in validator.iter_errors(document)]
    if faults:
        raise CleError(f"the document does not hold against the schema: {'; '.join(faults)}")


def _git(root: Path, *arguments: str) -> str:
    """Return what one Git command prints about the release commit."""
    completed = run("git", *arguments, cwd=root)
    if completed.returncode:
        raise CleError(f"Git does not answer: {completed.stderr.strip()}")
    return completed.stdout.strip()


def _release(root: Path, tag: str) -> tuple[list[str], datetime]:
    """Return the tags that a release follows, its own among them, and its time."""
    if tag not in _git(root, "tag", "--points-at", "HEAD").split():
        raise CleError(f"the tag {tag} does not name the commit of the checkout")
    committed = _git(root, "show", "-s", "--format=%cI", "HEAD")
    return _git(root, "tag", "--merged", "HEAD").split(), datetime.fromisoformat(committed)


def main(argv: Sequence[str] | None = None) -> int:
    """Write the document of the release that is checked out.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        The arguments, or ``None`` for those of the process.

    Returns
    -------
    int
        0 when the document was written, 1 when it was refused.
    """
    parser = argparse.ArgumentParser(description="Write the lifecycle document of a release.")
    parser.add_argument("--tag", required=True, help="the tag of the release, vX.Y.Z")
    parser.add_argument("--repository", required=True, help="the GitHub repository, owner/name")
    parser.add_argument("--root", type=Path, default=ROOT, help="the checkout of the release")
    parser.add_argument("--output", type=Path, required=True, help="the new file")
    arguments = parser.parse_args(argv)
    try:
        tags, moment = _release(arguments.root, arguments.tag)
        version = arguments.tag.removeprefix("v")
        document = build_cle(
            version, previous_release(version, tags), arguments.repository, moment
        )
        check_cle(document, SCHEMA.read_bytes())
        with arguments.output.open("x", encoding="utf-8") as target:
            target.write(json.dumps(document, indent=2) + "\n")
    except (OSError, ValueError) as fault:
        print(f"lifecycle document refused: {fault}", file=sys.stderr)
        return 1
    print(f"{arguments.output}: lifecycle of {PACKAGE} {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
