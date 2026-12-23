# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 row F19 and the commit-message hook analysis
"""Row F19: a commit-message hook that enforces Conventional Commits.

The cases are ported from the test suite of the ecosystem's reviewed Tier 0 v2 checker.
Configuration cases run over real committed repositories read through
:func:`rigor_foundry.tier0_repository.read_committed_tree`; hook and script cases
call the public :func:`rigor_foundry.tier0_commit_hooks.tool_enforces_conventional_commits`
on the exact texts. Nothing is substituted.
"""

from __future__ import annotations

import subprocess
from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_commit_hooks import tool_enforces_conventional_commits
from rigor_foundry.tier0_repository import RepoKind, Tier0Snapshot, read_committed_tree
from rigor_foundry.tier0_rules_f import F_ROWS
from rigor_foundry.tier0_view import Rule, Tier0View, build_view


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def row(rid: str) -> Rule:
    """Return the rule of one foundation row."""
    return dict(F_ROWS)[rid]


def _load(name: str, path: Path) -> Tier0View:
    """Return the view of a real committed repository, with no remote."""
    return build_view(
        read_committed_tree(_runner(), name, path, RepoKind.FLAGSHIP), Tier0Snapshot()
    )


def _view(root: Path, files: dict[str, str]) -> Tier0View:
    """Commit ``files`` to a new repository at ``root`` and return its view."""
    repository = GitRepository.create(root)
    for relative, text in files.items():
        repository.write_text(relative, text)
    repository.commit()
    return _load(root.name, repository.root)


def test_f19_accepts_commit_msg_conventional_regex_and_rejects_trailer_only(
    tmp_path: Path,
) -> None:
    """F19 accepts a commit-msg stage with a Conventional subject expression, not a trailer check."""
    rigor_cfg = (
        "default_install_hook_types: [pre-commit, commit-msg]\n"
        "stages: [commit-msg]\n"
        'CONVENTIONAL = re.compile(r"^(?:build|chore|ci|docs|feat|fix|perf|refactor|revert|style|test): .+")\n'
    )
    trailer_only_cfg = (
        "default_install_hook_types: [commit-msg]\n"
        "stages: [commit-msg]\n"
        'SEAT = re.compile(r"^Seat:\\s*([A-Za-z0-9-]+)$")\n'
    )
    assert (
        row("F19")(
            _view(
                tmp_path / "a",
                {"Makefile": "repo: https://github.com/compilerla/conventional-pre-commit"},
            )
        )
        == "y"
    )
    assert row("F19")(_view(tmp_path / "b", {"Makefile": rigor_cfg})) == "y"
    assert row("F19")(_view(tmp_path / "c", {"Makefile": trailer_only_cfg})) == "gap"
    assert row("F19")(_view(tmp_path / "d", {"README.md": "# Example"})) == "gap"


def test_f19_accepts_an_ast_verified_commit_msg_tool_and_rejects_decoys(tmp_path: Path) -> None:
    """F19 accepts AST-verified Python commit-msg hooks enforcing Conventional types and rejects decoys."""
    core_tool = '''"""Commit subject and trailer checker."""
CONVENTIONAL_TYPES = ("bench", "build", "chore", "ci", "docs", "feat", "fix", "perf", "refactor", "test")

def check_subject(commit_type: str) -> list[str]:
    violations: list[str] = []
    if commit_type not in CONVENTIONAL_TYPES:
        violations.append(f"unknown type {commit_type}")
    return violations
'''
    inline_pre_commit = """repos:
  - repo: local
    hooks:
      - id: commit-trailers
        entry: python tools/check_commit_trailers.py --stamp
        language: system
        stages: [commit-msg]
"""
    block_pre_commit = """repos:
  - repo: local
    hooks:
      - id: commit-trailers
        entry: .venv/bin/python -m tools.check_commit_trailers
        language: system
        stages:
          - commit-msg
"""
    # Positive 1: SYNAPSE-CHANNEL Core shape (inline stages + tuple + not in check)
    assert (
        tool_enforces_conventional_commits(
            inline_pre_commit, {"tools/check_commit_trailers.py": core_tool}
        )
        is True
    )

    # Positive 2: block-list stages + python -m + frozenset + annotated assignment + else rejection
    annotated_tool = """ALLOWED: frozenset[str] = frozenset({"feat", "fix", "docs", "chore"})

def verify(kind: str) -> int:
    if kind in ALLOWED:
        return 0
    return 1
"""
    assert (
        tool_enforces_conventional_commits(
            block_pre_commit, {"tools/check_commit_trailers.py": annotated_tool}
        )
        is True
    )

    # Positive 3: end-to-end git repo load() populates repo.pre_commit and repo.tool_scripts
    real_repo = tmp_path / "synapse_like"
    (real_repo / "tools").mkdir(parents=True)
    (real_repo / ".pre-commit-config.yaml").write_text(inline_pre_commit, encoding="utf-8")
    (real_repo / "tools" / "check_commit_trailers.py").write_text(core_tool, encoding="utf-8")
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=real_repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=real_repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=real_repo, check=True)
    subprocess.run(["git", "add", "."], cwd=real_repo, check=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", "feat: add commit hook"], cwd=real_repo, check=True
    )
    loaded = _load("synapse_like", real_repo)
    assert row("F19")(loaded) == "y"

    # Negative 1: hook only registered on pre-push / pre-commit (not commit-msg) -> gap
    wrong_stage = inline_pre_commit.replace("stages: [commit-msg]", "stages: [pre-push]")
    assert (
        tool_enforces_conventional_commits(
            wrong_stage, {"tools/check_commit_trailers.py": core_tool}
        )
        is False
    )

    # Negative 2: split decoy (hook A has commit-msg on other tool, hook B has pre-push on real tool) -> gap
    split_hooks = """repos:
  - repo: local
    hooks:
      - id: other
        entry: python tools/other.py
        stages: [commit-msg]
      - id: audit
        entry: python tools/check_commit_trailers.py
        stages: [pre-push]
"""
    assert (
        tool_enforces_conventional_commits(
            split_hooks,
            {
                "tools/other.py": "def main():\n    return 0\n",
                "tools/check_commit_trailers.py": core_tool,
            },
        )
        is False
    )

    # Negative 3: non-Python command (echo / cat) in entry -> gap
    echo_entry = inline_pre_commit.replace(
        "python tools/check_commit_trailers.py --stamp",
        "echo python tools/check_commit_trailers.py",
    )
    assert (
        tool_enforces_conventional_commits(
            echo_entry, {"tools/check_commit_trailers.py": core_tool}
        )
        is False
    )

    # Negative 4: remote repo (not repo: local) -> gap
    remote_repo = inline_pre_commit.replace("repo: local", "repo: https://example.com/hooks")
    assert (
        tool_enforces_conventional_commits(
            remote_repo, {"tools/check_commit_trailers.py": core_tool}
        )
        is False
    )

    # Negative 5: unused CONVENTIONAL_TYPES constant (no membership check) -> gap
    unused_const = (
        'CONVENTIONAL_TYPES = ("feat", "fix", "docs", "chore")\ndef main() -> int:\n    return 0\n'
    )
    assert (
        tool_enforces_conventional_commits(
            inline_pre_commit, {"tools/check_commit_trailers.py": unused_const}
        )
        is False
    )

    # Negative 6: docstring/comment-only decoy -> gap
    docstring_decoy = '''"""
CONVENTIONAL_TYPES = ("feat", "fix", "docs", "chore")
if commit_type not in CONVENTIONAL_TYPES:
    raise ValueError("bad")
"""
# if commit_type not in CONVENTIONAL_TYPES: return 1
def main() -> int:
    return 0
'''
    assert (
        tool_enforces_conventional_commits(
            inline_pre_commit, {"tools/check_commit_trailers.py": docstring_decoy}
        )
        is False
    )

    # Negative 7: no-op pass branch (does not refuse unknown types) -> gap
    noop_branch = """CONVENTIONAL_TYPES = ("feat", "fix", "docs", "chore")
def check_subject(commit_type: str) -> int:
    if commit_type not in CONVENTIONAL_TYPES:
        pass
    return 0
"""
    assert (
        tool_enforces_conventional_commits(
            inline_pre_commit, {"tools/check_commit_trailers.py": noop_branch}
        )
        is False
    )

    # Negative 8: incomplete type set (<4 core types) or syntax error -> gap
    too_few = """CONVENTIONAL_TYPES = ("feat", "fix")
def check_subject(commit_type: str) -> int:
    if commit_type not in CONVENTIONAL_TYPES:
        return 1
    return 0
"""
    assert (
        tool_enforces_conventional_commits(
            inline_pre_commit, {"tools/check_commit_trailers.py": too_few}
        )
        is False
    )
    assert (
        tool_enforces_conventional_commits(
            inline_pre_commit, {"tools/check_commit_trailers.py": "def broken(:\n"}
        )
        is False
    )


def test_the_tool_check_needs_a_hook_file_and_a_script() -> None:
    """Without a hook configuration, a ``commit-msg`` entry or a script there is nothing to accept."""
    tool = 'TYPES = ("feat", "fix", "docs", "chore")\n'
    hook = "repos:\n  - repo: local\n    hooks:\n      - id: msg\n        entry: python tools/msg.py\n        stages: [commit-msg]\n"
    assert not tool_enforces_conventional_commits("", {"tools/msg.py": tool})
    assert not tool_enforces_conventional_commits(hook, {})
    assert not tool_enforces_conventional_commits("repos: []\n", {"tools/msg.py": tool})
    assert not tool_enforces_conventional_commits(hook, {"src/msg.py": tool})


_TOOL = (
    'TYPES = ("feat", "fix", "docs", "chore")\n'
    "\n"
    "def check(kind: str) -> None:\n"
    "    if kind not in TYPES:\n"
    "        raise SystemExit(1)\n"
)
_HOOK = "      - id: msg\n        entry: python tools/msg.py\n        stages: [commit-msg]\n"
_LOCAL = "repos:\n  - repo: local\n    hooks:\n" + _HOOK


@pytest.mark.parametrize(
    ("pre_commit", "expected"),
    [
        pytest.param(
            _LOCAL.replace("stages: [commit-msg]", "stages: commit-msg"), True, id="scalar-stage"
        ),
        pytest.param(
            _LOCAL.replace("stages: [commit-msg]", "stages: ''"), False, id="empty-scalar-stage"
        ),
        pytest.param(
            _LOCAL.replace(
                "        stages: [commit-msg]\n",
                "        stages:\n\n          - commit-msg\n          -\n        language: system\n",
            ),
            True,
            id="block-stages-with-blank-and-empty-item",
        ),
        pytest.param(
            _LOCAL.replace(
                "        stages: [commit-msg]\n", "        stages:\n      - commit-msg\n"
            ),
            False,
            id="block-stages-ended-by-dedent",
        ),
        pytest.param(_LOCAL + "        not a key value line\n", True, id="hook-line-without-key"),
        pytest.param(
            _LOCAL.replace(
                "entry: python tools/msg.py", "entry: |\n          python tools/msg.py"
            ),
            True,
            id="block-scalar-entry",
        ),
        pytest.param(
            _LOCAL.replace(
                "entry: python tools/msg.py", "entry: >-\n          python\n          tools/msg.py"
            ),
            True,
            id="folded-entry",
        ),
        pytest.param(
            _LOCAL.replace(
                "entry: python tools/msg.py",
                "entry: >-\n          echo\n          python tools/msg.py",
            ),
            False,
            id="folded-entry-that-only-names-the-script",
        ),
        pytest.param(
            _LOCAL
            + "        args: |\n          --strict\n\n          --quiet\n        verbose: true\n",
            True,
            id="block-scalar-other-key",
        ),
        pytest.param(
            "repos:\n  - repo: local\n    hooks:\n\n" + _HOOK + "\n      - id: other\n",
            True,
            id="blank-lines-between-hooks",
        ),
        pytest.param(
            "repos:\n  - repo: local\n    hooks:\n  - repo: other\n",
            False,
            id="hooks-without-items",
        ),
        pytest.param(
            "repos:\n  - repo: local\n    hooks:\n      id: msg\n", False, id="hooks-not-a-list"
        ),
        pytest.param(
            "repos:\n  - repo: local\n    hooks:\n      -\n        id: msg\n"
            "        entry: python tools/msg.py\n        stages: [commit-msg]\n",
            True,
            id="dash-alone-then-properties",
        ),
        pytest.param(
            "\n  stray: 1\n- item\ndefault_install_hook_types: |\n  - commit-msg\n"
            "minimum_pre_commit_version: '3.0'\n" + _LOCAL,
            True,
            id="top-level-noise-before-repos",
        ),
        pytest.param(
            "repos:\nci:\n  autofix: false\n" + _LOCAL, True, id="empty-repos-then-later-repos"
        ),
        pytest.param("repos:\n  key: value\n", False, id="repos-not-a-list"),
        pytest.param(_LOCAL + "\nci:\n  skip: []\n", True, id="repos-ended-by-top-level-key"),
        pytest.param(
            "repos:\n  - hooks:\n" + _HOOK + "    repo: local\n", True, id="hooks-before-repo-name"
        ),
        pytest.param(
            "repos:\n  - rev: |\n      v1\n    repo: local\n    hooks:\n" + _HOOK,
            True,
            id="block-scalar-first-repo-key",
        ),
        pytest.param(
            "repos:\n  - rev: v1\n    repo: local\n    hooks:\n" + _HOOK,
            True,
            id="plain-first-repo-key",
        ),
        pytest.param(
            "repos:\n  - not a key\n    repo: local\n    hooks:\n" + _HOOK,
            True,
            id="first-repo-line-without-key",
        ),
        pytest.param(
            "repos:\n  -\n    repo: local\n    rev: |\n      v1\n    pinned: yes\n    loose words\n    hooks:\n"
            + _HOOK,
            True,
            id="dash-alone-repo-with-mixed-properties",
        ),
        pytest.param(
            "repos:\n  - repo: 'local'\n    hooks:\n"
            "      - id: msg\n        entry: 'python tools/msg.py' # run the checker\n"
            '        name: "a #hash \\" quoted"\n        stages: [commit-msg]\n',
            True,
            id="quoted-values-and-comments",
        ),
        pytest.param(_LOCAL.replace("repo: local", "repo: remote"), False, id="non-local-repo"),
        pytest.param(
            _LOCAL.replace("python tools/msg.py", "python -m tools.msg"),
            True,
            id="module-invocation",
        ),
        pytest.param(
            _LOCAL.replace("python tools/msg.py", "if true; then python -m tools.msg; fi"),
            True,
            id="module-invocation-behind-a-shell-word",
        ),
        pytest.param(
            _LOCAL.replace("python tools/msg.py", ">-\n          python\n          tools/msg.py"),
            True,
            id="folded-entry",
        ),
        pytest.param(
            _LOCAL.replace("python tools/msg.py", "|\n          python -m\n          tools.msg"),
            True,
            id="module-invocation-over-two-lines",
        ),
        pytest.param(
            _LOCAL.replace(
                "python tools/msg.py",
                "|\n          bash -c '\n          python -m tools.msg'",
            ),
            True,
            id="module-invocation-in-a-shell-script",
        ),
        pytest.param(
            _LOCAL.replace("python tools/msg.py", "A=1&&echo python -m tools.msg"),
            False,
            id="module-named-by-another-command",
        ),
        pytest.param(
            _LOCAL.replace("python tools/msg.py", "echo do-venv/bin/python tools/msg.py"),
            False,
            id="path-that-begins-like-a-shell-word",
        ),
        pytest.param(
            _LOCAL.replace("python tools/msg.py", "bash tools/msg.py"), False, id="not-python"
        ),
        pytest.param(
            _LOCAL.replace(
                "        stages: [commit-msg]\n",
                "        stages:\n          - commit-msg\n            continued\n",
            ),
            True,
            id="block-stages-with-continuation-line",
        ),
        pytest.param(
            "repos:\n\n  - repo: local\n    hooks:\n" + _HOOK,
            True,
            id="blank-line-before-first-repo",
        ),
        pytest.param(
            "repos:\n  - repo: local\n    hooks:\n      - id: msg\n        stages: [commit-msg]\n"
            "        entry: |\n          python tools/msg.py",
            True,
            id="block-scalar-entry-at-end-of-file",
        ),
    ],
)
def test_hook_configuration_shapes(pre_commit: str, expected: bool) -> None:
    """Every YAML shape the hook reader handles decides acceptance by the hook it finds."""
    assert tool_enforces_conventional_commits(pre_commit, {"tools/msg.py": _TOOL}) is expected


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        pytest.param("def broken(:\n", False, id="syntax-error"),
        pytest.param(
            'TYPES = ("feat", 1, "fix", "docs")\nif k not in TYPES:\n    raise X\n',
            False,
            id="non-string-tuple",
        ),
        pytest.param(
            'TYPES = {"feat": 1, "fix": 2, "docs": 3, "chore": 4}\nif k not in TYPES:\n    raise X\n',
            True,
            id="dict-keys",
        ),
        pytest.param("TYPES = {}\nif k not in TYPES:\n    raise X\n", False, id="empty-dict"),
        pytest.param(
            'TYPES = {1: "feat"}\nif k not in TYPES:\n    raise X\n',
            False,
            id="non-string-dict-keys",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "Docs", "chore")\nif k not in TYPES:\n    raise X\n',
            False,
            id="invalid-token",
        ),
        pytest.param(
            'TYPES = ("feat", "fix")\nif k not in TYPES:\n    raise X\n', False, id="too-few-types"
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\nif k not in TYPES:\n    pass\n',
            False,
            id="pass-only-branch",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\ndef f(k):\n    if k in TYPES:\n        return 0\n'
            "    raise SystemExit(1)\n",
            True,
            id="early-return-then-rejection",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\nif k in TYPES:\n    x = 1\n',
            False,
            id="accept-without-fallback",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\nif a:\n    pass\nelif k in TYPES:\n    x = 1\n',
            False,
            id="elif-without-fallback",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\nif not k in TYPES:\n    raise X\n',
            True,
            id="negated",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\nif k not in TYPES or strict:\n    raise X\n',
            True,
            id="inside-boolean-operation",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\nassert k in TYPES\n', True, id="assert"
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\ndef f(k):\n    return k in TYPES\n',
            True,
            id="return",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\nx = 0 if k in TYPES else 1\n',
            True,
            id="if-expression",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\nflag = k in TYPES\nif a < k in TYPES:\n    raise X\n'
            'if k == "feat":\n    raise X\nif k not in OTHER:\n    raise X\n',
            False,
            id="no-enforcing-comparison",
        ),
        pytest.param(
            'if k not in ["feat", "fix", "docs", "chore"]:\n    raise X\n',
            True,
            id="inline-literal-set",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\nif k not in TYPES:\n    "rejected"\n',
            False,
            id="constant-only-branch",
        ),
        pytest.param(
            'TYPES = ("feat", "fix", "docs", "chore")\ndef f(k):\n    if a:\n        pass\n    elif k in TYPES:\n'
            "        return 0\n    raise SystemExit(1)\n",
            False,
            id="elif-with-return-is-not-a-fallback",
        ),
        pytest.param(
            'obj.TYPES = ("feat", "fix", "docs", "chore")\nif k not in obj.TYPES:\n    raise X\n',
            False,
            id="attribute-target-is-not-a-type-set-name",
        ),
    ],
)
def test_script_shapes(script: str, expected: bool) -> None:
    """A script counts only when its syntax tree enforces membership of a Conventional type set."""
    assert tool_enforces_conventional_commits(_LOCAL, {"tools/msg.py": script}) is expected
