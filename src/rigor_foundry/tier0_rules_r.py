# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 release rows
"""The 25 release rows of the Tier 0 v2 profile, R01–R25.

Ported from the ecosystem's reviewed Tier 0 v2 checker (its release rows and the
R02, R23 and R25 rules; sha256 ``78c962c9…``), marker for marker. A release row
is ``pending`` until the repository is published on PyPI or carries a ``v*``
release tag. R02 asks for an SLSA Build L3 signer workflow at the commit of the newest
release (:mod:`rigor_foundry.tier0_slsa_workflows`) and is ``y`` only when a sealed
verification packet in the snapshot verifies that release against it
(:mod:`rigor_foundry.tier0_slsa_packets`); with the workflow alone it is
``check``. The module stays AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid
modules, by the rights holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from .tier0_repository import CommittedTree, read_committed_tree
from .tier0_rules_p import generated
from .tier0_slsa_packets import VerifiedPacket, packet_verifies_repo
from .tier0_slsa_workflows import Release, matching_l3_signer_workflows, newest_release
from .tier0_view import Rule, Status, Tier0View, always, at, when_read, words_in_order

CLE_CONTENT_RE = re.compile(r'"(?:events|definitions|cleVersion)"\s*:|ECMA-428', re.IGNORECASE)
CREDIT_ROLE_RE = re.compile(
    r"\b(Conceptualization|Methodology|Validation|Formal analysis|Investigation|Resources|Data curation"
    r"|Writing\s*[-\u2013\u2014]\s*original draft|Writing\s*[-\u2013\u2014]\s*review|Visualization|Supervision"
    r"|Project administration|Funding acquisition)\b"
)
AI_TOPIC_RE = re.compile(
    r"(?:\b(?:AI|COPE)\b|(?i:\bagentic\b|\bartificial intelligence\b|\bgenerative ai\b|\bai[- ]assisted\b))"
)
DISCLOSURE_CONTEXT_RE = re.compile(
    r"\b(?:disclos\w*|declar\w*|statement|acknowledg\w*|no generative|assist\w*|tool(?:s)?|policy)\b",
    re.IGNORECASE,
)
_VEX_FILE = words_in_order(r"\bvex\b", r"\.json", r"[\w.-]")
"""The name of a VEX document, never the instruction encoding of the same name."""

_CRATE = re.compile(r"(?:[^/]+-)?ro-crate-metadata\.json")
"""The descriptor of an RO-Crate. A crate apart from its files has a prefix and a hyphen
before the name."""

_PUSHES_IMAGE = r"docker/build-push-action|(?<![-\w])push:\s*true"


def has_image_to_scan(view: Tier0View) -> bool:
    """Return whether someone runs or receives a container image of the repository.

    ClusterFuzzLite builds ``.clusterfuzzlite/Dockerfile`` for one CI job on a base image
    of OSS-Fuzz, whose findings belong to the maintainers of that image. That file alone
    therefore starts no scan. Any other Dockerfile does, also one that no workflow pushes,
    and so does a workflow that pushes an image, whatever the path of its Dockerfile.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    bool
        Whether the image scan applies.
    """
    return view.file(r"^(?!\.clusterfuzzlite/)(.*/)?Dockerfile") or view.has(
        _PUSHES_IMAGE, view.wf
    )


def _at_release(tree: CommittedTree, release: Release | None) -> CommittedTree:
    """Return the repository as it was at a release, or as audited when none is known."""
    if release is None or release.commit == tree.revision:
        return tree
    return read_committed_tree(
        tree.runner, tree.name, tree.path, tree.kind, revision=release.commit
    )


def slsa_provenance_status(view: Tier0View) -> Status:
    """R02: an SLSA Build L3 signer workflow, verified by a sealed packet.

    Both belong to the newest release in the audited history. Where the history shows
    none, as for a package without tags, the audited commit is read and nothing can
    verify it.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    Status
        ``pending`` before a release; ``gap`` without a conforming signer
        workflow; ``y`` when a packet in the snapshot verifies the release
        against one; otherwise ``check``.
    """
    if not view.released:
        return "pending"
    release = newest_release(view.committed)
    matches = matching_l3_signer_workflows(
        _at_release(view.committed, release), "" if release is None else release.tag
    )
    if not matches:
        return "gap"
    name = view.committed.name
    packets = [
        packet
        for packet in view.snapshot.slsa_verification_packets
        if isinstance(packet, VerifiedPacket)
    ]
    if release is None or not name:
        return "check"
    verified = any(
        packet_verifies_repo(packet, name.lower(), matches, release) for packet in packets
    )
    return "y" if verified else "check"


def cle_on_release(view: Tier0View) -> bool:
    """R23: an ECMA-428 lifecycle document on the release, never a generic lifecycle file.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    bool
        Whether a committed CLE document has CLE content, or a workflow publishes one.
    """
    if view.cle_docs and CLE_CONTENT_RE.search(view.cle_docs):
        return True
    return bool(re.search(r"ecma[-_]?428|(?:^|[^a-z0-9_.-])cle\.json\b", view.wf, re.IGNORECASE))


def has_research_crate(view: Tier0View) -> bool | None:
    """R19: an RO-Crate in the tree or among the files of the newest release.

    A crate that describes the files of a release is made with the release, so the tree of
    its commit cannot hold it.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    bool | None
        Whether there is a descriptor, or ``None`` when the tree has none and nobody read
        the files of the release.
    """
    in_tree = any(_CRATE.fullmatch(path.rpartition("/")[2]) for path in view.committed.files)
    return in_tree or when_read(
        view.remote.release_files,
        lambda names: any(_CRATE.fullmatch(name) for name in names),
    )


def paper_disclosure_and_credit(view: Tier0View) -> bool:
    """R25: CRediT contributor roles and an explicit AI disclosure in ``paper.md``.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    bool
        Whether the paper names CRediT or at least two of its roles, and discloses
        the use of AI in a disclosure context.
    """
    text = view.paper
    if not text:
        return False
    has_credit = bool(re.search(r"\bCRediT\b", text)) or (
        len({found.group(1).lower() for found in CREDIT_ROLE_RE.finditer(text)}) >= 2
    )
    has_disclosure = bool(AI_TOPIC_RE.search(text)) and bool(DISCLOSURE_CONTEXT_RE.search(text))
    return has_credit and has_disclosure


def _r(
    ok: Callable[[Tier0View], bool | None],
    applies: Callable[[Tier0View], bool | None] = always,
    absent: Status = "gap",
) -> Rule:
    """Return the rule of a release row."""
    return at("R", ok, applies, absent)


R_ROWS: tuple[tuple[str, Rule], ...] = (
    (
        "R01",
        _r(
            lambda view: (
                view.file(r"^\.github/workflows/(release|publish)")
                and view.has(r"pypa/gh-action-pypi-publish|maturin publish|twine upload", view.wf)
                and view.has(r"attest-build-provenance|attestations:", view.wf)
            )
        ),
    ),
    ("R02", slsa_provenance_status),
    (
        "R03",
        _r(
            lambda view: view.has(r"cibuildwheel|maturin-action", view.wf),
            lambda view: view.native,
        ),
    ),
    ("R04", _r(lambda view: when_read(view.remote.tag_verified, lambda state: state == "true"))),
    (
        "R05",
        _r(
            lambda view: (
                view.has(r"pypi(\.org|/v/)|badge\.fury|shields\.io/pypi/v", view.readme)
                and view.snapshot.pypi_published
            )
        ),
    ),
    (
        "R06",
        _r(
            lambda view: (
                view.has(r"refs/heads/metrics|pypistats|pepy", view.wf)
                and view.has(r"pepy|pypi/dm", view.readme)
                and when_read(view.remote.branches, lambda names: "metrics" in names)
            )
        ),
    ),
    ("R07", _r(lambda view: view.has(r"zenodo\.org/badge|doi\.org/10\.5281", view.readme))),
    ("R08", _r(lambda view: view.has(r"conda-forge", view.readme), absent="owner")),
    ("R09", _r(lambda view: view.file(r"(^|/)paper\.md$"), absent="owner")),
    (
        "R10",
        _r(
            lambda view: view.has(
                r"sigstore/gh-action-sigstore-python|\.sigstore|cosign sign-blob", view.wf
            )
        ),
    ),
    ("R11", _r(lambda view: view.has(r"twine check|check-wheel-contents|validate-pyproject"))),
    ("R12", _r(lambda view: view.has(r"diffoscope|reprotest", view.wf))),
    ("R13", _r(lambda view: view.has(r"\bmike\b"))),
    ("R14", _r(lambda view: view.has("openvex|vexctl|" + _VEX_FILE))),
    ("R15", _r(lambda view: view.has(r"auditwheel|abi3audit"), lambda view: view.native)),
    ("R16", _r(lambda view: view.remote.pypi_reviewer)),
    ("R17", _r(lambda view: view.has(r"trivy|grype", view.wf), has_image_to_scan)),
    (
        "R18",
        _r(
            lambda view: view.has(r"cosign sign\b|cosign-installer", view.wf),
            lambda view: view.has(_PUSHES_IMAGE, view.wf),
        ),
    ),
    ("R19", _r(has_research_crate, absent="check")),
    (
        "R20",
        lambda view: generated(
            view,
            "R",
            view.has(words_in_order(r"predicate[-_]type:\s*", "conformance", r"\S"), view.wf),
        ),
    ),
    (
        "R21",
        _r(
            lambda view: view.has(r"attestations:\s*true|gh-action-pypi-publish", view.wf),
            lambda view: view.snapshot.pypi_published,
        ),
    ),
    (
        "R22",
        _r(
            lambda view: view.has(r"\boras\b|cosign attach|referrers", view.wf),
            lambda view: view.has(_PUSHES_IMAGE, view.wf),
        ),
    ),
    ("R23", _r(cle_on_release)),
    (
        "R24",
        _r(
            lambda view: (
                view.has(r"pkg:|cyclonedx|syft", view.wf)
                and view.has(r"csaf|cvss[-_ ]?v?4|ssvc", view.wf)
            ),
            lambda view: view.released,
        ),
    ),
    ("R25", _r(paper_disclosure_and_credit, lambda view: view.file(r"(^|/)paper\.md$"))),
)


def evaluate_release_rows(view: Tier0View) -> dict[str, Status]:
    """Return the status of every release row for one repository.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    dict[str, Status]
        Row id to status, in profile order.
    """
    return {row_id: rule(view) for row_id, rule in R_ROWS}
