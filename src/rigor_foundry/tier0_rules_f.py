# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 foundation rows (F family)
"""The 37 foundation rows of the Tier 0 v2 profile, F01–F38 without the retired F33.

Ported from the ecosystem's reviewed Tier 0 v2 checker (its rows, ``docker``,
``agpl_baseline_status``, ``declared_editions``, ``has_reuse_lint`` and the F19 hook
rules; sha256 ``78c962c9…``), marker for marker, except F20, which requires a trusted
signature (see :func:`signed_head`). Two inputs replace the checker's own I/O: the signature status of F20 comes
from :meth:`rigor_foundry.tier0_repository.CommittedTree.signature_status`, and the
approved owner-decision digests of F32 come from the captured
:class:`rigor_foundry.tier0_repository.Tier0Snapshot`. The module stays
AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid modules, by the rights holder's
decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Final

from rigor_foundry.tier0_commit_hooks import (
    CONVENTIONAL_HOOK_STAGE_RE,
    CONVENTIONAL_SUBJECT_REGEX_RE,
    tool_enforces_conventional_commits,
)
from rigor_foundry.tier0_reuse_hook import reuse_hook_commands
from rigor_foundry.tier0_view import (
    LINE_START,
    Rule,
    Status,
    Tier0View,
    always,
    at,
    remote_row,
    when_read,
    words_in_order,
)

_QUIET: Final = r"\s(?:-q|--quiet)\b"
_OF_COMMAND: Final = r"[^\n&;|]"
STRICT_SITE_BUILD: Final = (
    words_in_order(
        "(?:mkdocs|zensical) build", r"--strict\b", between=rf"(?!{_QUIET}){_OF_COMMAND}"
    )
    + rf"(?!{_OF_COMMAND}{{0,200}}{_QUIET})"
)
"""A build of a site that a warning stops.

MkDocs 1.6 counts no warning when it is quiet, so a strict and quiet build passes with a broken
link. The command ends at the end of the line or at the next command.
"""

AGPL = "AGPL-3.0-or-later"
"""The ecosystem's baseline licence identifier."""

DECISION_DIGEST = re.compile(r"Decision record:\s*sha256:([0-9a-f]{64})")
"""A public-safe citation of a sealed owner decision in ``REUSE.toml``."""

GOVERNANCE = (
    r"^LICENSE",
    r"^NOTICE",
    r"(^|\.github/)SECURITY\.md$",
    r"(^|\.github/)CONTRIBUTING\.md$",
    r"(^|\.github/)CODE_OF_CONDUCT\.md$",
    r"^GOVERNANCE\.md$",
    r"(^|\.github/)SUPPORT\.md$",
    r"(^|/)CODEOWNERS$",
    r"^\.github/(ISSUE_TEMPLATE/|PULL_REQUEST_TEMPLATE|pull_request_template)",
)
"""Path patterns of the governance files F01 requires, every one of them."""

REUSE_GLOBAL_OPT = (
    r"(?:--(?:debug|suppress-deprecation|include-submodules|include-meson-subprojects|no-multiprocessing)"
    r"|--root(?:=|\s+)(?!\S*\breuse(?!\S))\S+)"
)
"""Global options ``reuse`` accepts before its subcommand.

A folder whose name ends in the word ``reuse`` is no value here: the command is then found from
that word on, and a line that repeats it is not read again from every one.
"""

REUSE_LINT_RE = re.compile(
    rf"(?:\breuse(?:\s+{REUSE_GLOBAL_OPT})*\s+lint(?![-\w])|fsfe/reuse-action)",
    re.IGNORECASE,
)
"""A ``reuse lint`` run or the REUSE action; ``reuse lint-file`` does not count."""


def docker(view: Tier0View) -> bool:
    """Return whether a Dockerfile is tracked."""
    return view.file(r"(^|/)Dockerfile")


def has_conventional_commits_hook(view: Tier0View) -> bool:
    """F19: a commit-message hook enforces Conventional Commits.

    Accepted are commitlint, conventional-pre-commit or commitizen; a ``commit-msg``
    stage with a Conventional subject expression; or a ``commit-msg`` hook running a
    repository script whose syntax tree enforces a Conventional type set.
    """
    if view.has(r"commitlint|conventional-pre-commit|commitizen"):
        return True
    if CONVENTIONAL_HOOK_STAGE_RE.search(view.cfg) and CONVENTIONAL_SUBJECT_REGEX_RE.search(
        view.cfg
    ):
        return True
    return tool_enforces_conventional_commits(view.pre_commit, view.tool_scripts)


def has_reuse_lint(view: Tier0View) -> bool:
    """F36/F38: the configuration runs ``reuse [<global-opts>] lint`` or the REUSE action.

    The official commit hook counts by the command it runs, which its id does not say.
    """
    texts = (view.cfg, *reuse_hook_commands(view.pre_commit))
    return any(REUSE_LINT_RE.search(text) for text in texts)


def agpl_baseline_status(view: Tier0View) -> Status:
    """F32: the AGPL baseline, or a cited and approved owner decision for another licence.

    Returns
    -------
    Status
        ``y`` when the manifest and ``LICENSE`` declare AGPL-3.0-or-later (or, for an
        architecture-only repository without a ``[project]`` table, ``LICENSE``,
        ``REUSE.toml`` and ``CITATION.cff`` do); ``y`` when ``REUSE.toml`` cites the
        digest of an approved owner decision; ``check`` when the cited digest is not
        among the approved ones; otherwise ``gap``.
    """
    manifests = view.pyproject + "\n" + view.cfg
    declared = bool(
        re.search(
            LINE_START + r'"?license"?\s*[=:][{"\s]*+[^\n]*' + re.escape(AGPL),
            manifests,
            re.MULTILINE,
        )
    )
    text = "GNU AFFERO GENERAL PUBLIC LICENSE" in view.license_text
    if declared and text:
        return "y"
    if (
        bool(view.pyproject)
        and not view.project
        and text
        and ".coordination" not in view.reuse
        and bool(
            re.search(
                r'SPDX-License-Identifier\s*=\s*["\']' + re.escape(AGPL) + r'["\']', view.reuse
            )
        )
        and bool(
            re.search(
                LINE_START + r"license\s*:\s*[\"']?" + re.escape(AGPL) + r"(?:[\"']|\s|$)",
                view.citation,
                re.MULTILINE,
            )
        )
    ):
        return "y"
    if not view.license_text.strip() or ".coordination" in view.reuse:
        return "gap"
    match = DECISION_DIGEST.search(view.reuse)
    if not match:
        return "gap"
    return "y" if match.group(1) in view.snapshot.approved_decision_digests else "check"


def declared_editions(view: Tier0View) -> bool:
    """F35: every language present declares its edition or compatibility floor."""
    checks: list[bool] = []
    if view.pyproject:
        if view.project:
            checks.append(view.has(LINE_START + r"requires-python\s*=", view.pyproject))
        else:
            checks.append(
                view.has(
                    LINE_START
                    + r"(?:requires-python|target-version|python_version|python-version)\s*=",
                    view.pyproject,
                )
            )
    if view.cargo:
        checks.append(
            view.has(LINE_START + r"edition\s*=") and view.has(LINE_START + r"rust-version\s*=")
        )
    files = view.tracked_files()
    if any(
        name.endswith((".ts", ".tsx", ".mts", ".cts"))
        and not name.endswith((".d.ts", ".d.mts", ".d.cts"))
        for name in files
    ):
        checks.append(any(re.fullmatch(r"tsconfig[^/]*\.json", Path(name).name) for name in files))
    if view.file(r"\.jl$"):
        checks.append(view.file(r"(^|/)Project\.toml$"))
    return all(checks) if checks else True


def signed_head(view: Tier0View) -> bool | None:
    """F20: the mirror requires signatures and a trusted key signed the audited commit.

    Trusted means Git reports ``G`` for the commit against the snapshot's pinned
    allowed-signers file. Without a pinned file the status would depend on the
    auditing host's Git configuration, so the row is a gap. Every other status is a
    gap too: no signature, a status Git cannot report, an unknown or untrusted key
    (an empty list or one naming another key gives ``U``), an expired or revoked key,
    a bad signature and one that cannot be checked. This deliberately diverges from
    the reference checker, which accepted any status but none: ACAACS ruling of
    2026-12-21.

    Parameters
    ----------
    view : Tier0View
        The committed tree and the captured remote facts.

    Returns
    -------
    bool | None
        Whether the mirror requires signatures and the head's signature is ``G``.
        ``None`` when it is and nobody read what the mirror requires.
    """
    allowed = view.snapshot.allowed_signers
    trusted = (
        bool(view.revision)
        and allowed is not None
        and view.committed.signature_status(allowed) == "G"
    )
    return trusted and view.remote.signatures


def _f(
    ok: Callable[[Tier0View], bool | None],
    applies: Callable[[Tier0View], bool | None] = always,
    absent: Status = "gap",
) -> Rule:
    """Return the rule of a foundation row."""
    return at("F", ok, applies, absent)


F_ROWS: tuple[tuple[str, Rule], ...] = (
    ("F01", _f(lambda r: all(r.file(p) for p in GOVERNANCE))),
    ("F02", _f(lambda r: r.file(r"^CITATION\.cff$") and r.file(r"^\.zenodo\.json$"))),
    ("F03", _f(lambda r: r.file(r"^codemeta\.json$"))),
    ("F04", _f(lambda r: r.has(r"^[ \t]*strict\s*=\s*true\s*$"))),
    ("F05", _f(lambda r: r.has(r"gitleaks") and r.has(r"\btypos\b"))),
    ("F06", _f(lambda r: r.has(r"semgrep"))),
    (
        "F07",
        _f(
            lambda r: (
                r.has(r"scorecard", r.wf)
                and r.has(r"sbom|cyclonedx|\bsyft\b|spdx[-_.]json", r.wf)
                and (r.has(r"codeql", r.wf) or r.remote.codeql_default)
            )
        ),
    ),
    ("F08", _f(lambda r: r.has(r"harden-runner", r.wf))),
    ("F09", _f(lambda r: r.has(r"osv-scanner"))),
    ("F10", _f(lambda r: r.file(r"^\.devcontainer/|^(pixi\.toml|flake\.nix|shell\.nix)$"))),
    (
        "F11",
        remote_row(
            lambda m: when_read(m.branches, lambda names: names <= {"main", "metrics", "gh-pages"})
        ),
    ),
    ("F12", _f(lambda r: r.site)),
    ("F13", _f(lambda r: r.has(r"lychee|linkcheck|link-check|markdown-link-check"))),
    ("F14", _f(lambda r: r.has(r"pa11y|axe-core|@axe-core|lighthouse"), lambda r: r.site)),
    ("F15", _f(lambda r: r.has(r"towncrier|\bscriv\b") or r.file(r"^changelog\.d/"))),
    ("F16", _f(lambda r: r.has(r"dependency-review-action", r.wf))),
    ("F17", _f(lambda r: r.has(r"\bbandit\b"))),
    ("F18", _f(lambda r: r.has(r"actionlint|zizmor"))),
    ("F19", _f(has_conventional_commits_hook)),
    ("F20", _f(signed_head)),
    ("F21", _f(lambda r: r.has(r"llms\.txt|llmstxt") or r.file(r"llms\.txt$"), lambda r: r.site)),
    (
        "F22",
        _f(
            # ``actionlint -shellcheck=`` switches ShellCheck off.
            lambda r: r.has(r"(?<![-\w])shellcheck\b|\baction-shellcheck\b"),
            lambda r: r.file(r"\.sh$"),
        ),
    ),
    ("F23", _f(lambda r: r.has(r"hadolint"), docker)),
    (
        "F24",
        _f(
            lambda r: (
                r.has(r"yamllint")
                and r.has(r"markdownlint|mdformat|pymarkdown|\brumdl\b")
                and r.has(r"taplo|toml-sort")
            )
        ),
    ),
    ("F25", _f(lambda r: r.has(r"\bvale\b") or r.file(r"^\.vale\.ini$"))),
    (
        "F26",
        _f(
            lambda r: r.has(
                r"^strict:\s*true|"
                + STRICT_SITE_BUILD
                + "|"
                + words_in_order("(?:sphinx-build|SPHINXOPTS)", "-W")
            ),
            lambda r: r.site,
        ),
    ),
    ("F27", _f(lambda r: r.file(r"(?i)threat[-_ ]?model"))),
    ("F28", _f(lambda r: r.file(r"(?i)(^|/)SECURITY[-_]INSIGHTS\.ya?ml$"))),
    ("F29", _f(lambda r: r.file(r"(^|/)MAINTAINERS(\.md)?$"))),
    ("F30", remote_row(lambda m: m.linear)),
    (
        "F31",
        _f(
            lambda r: r.tree(r"SPEC[ -]?0\b|spec-0000") and r.has(r"(?<![\d.v])3\.15(?!\d)", r.wf),
            lambda r: r.project,
        ),
    ),
    ("F32", agpl_baseline_status),
    ("F34", _f(lambda r: r.file(r"^\.editorconfig$"))),
    ("F35", _f(declared_editions)),
    (
        "F36",
        _f(
            lambda r: (bool(r.reuse) or r.file(r"^\.reuse/dep5$")) and has_reuse_lint(r),
            lambda r: r.file(r"\.(woff2?|ttf|otf|png|svg|webp|jpg|jpeg)$"),
        ),
    ),
    ("F37", _f(lambda r: r.has(r"Work-Item:"), absent="check")),
    (
        "F38",
        _f(
            lambda r: (
                (bool(r.reuse) or r.file(r"^\.reuse/dep5$"))
                and r.file(r"^NOTICE")
                and has_reuse_lint(r)
            )
        ),
    ),
)
"""The foundation rows in profile order, each with its stage, applicability and marker."""


def evaluate_foundation_rows(view: Tier0View) -> dict[str, Status]:
    """Return the status of every foundation row for one repository.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    dict[str, Status]
        Row id to status, in profile order.
    """
    return {row_id: rule(view) for row_id, rule in F_ROWS}
