# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 commit-message hook analysis
"""Decide whether a repository's commit-message hook enforces Conventional Commits.

Ported from the ecosystem's reviewed reference checker (sha256 ``78c962c9…``), for row
F19, unchanged but for the patterns of a Python command and of a hook stage: the
checker's own read a long line again from every separator, so a hostile file could stop
the audit. It reads the committed ``.pre-commit-config.yaml`` and the repository's own ``tools/`` and
``scripts/`` Python sources as text and as syntax trees; it never imports or runs
them. The module stays AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid modules,
by the rights holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

_TOOL_SCRIPT_RE = re.compile(r"^(?:tools|scripts)/[^/]+\.py$")
TOOL_SCRIPT_RE = _TOOL_SCRIPT_RE
"""Paths of the repository-owned Python scripts a commit-message hook may run."""


_SHELL_WORD = r"""(?:[^\s;&|"']|"[^"\s]*"|'[^'\s]*')+"""
"""One word of a shell command. It ends where the next command starts, unless that is quoted."""

_GAP = r"(?:[^\S\n]|\\\r?\n)+"
"""The space between two words of one command, over a line that a backslash continues."""

_RUNNER_OPTION = (
    r"(?:(?:-[pw]|--(?:default-index|directory|env-file|extra|group|index|no-extra|no-group"
    r"|only-group|package|project|python|with|with-editable|with-requirements))"
    rf"{_GAP}{_SHELL_WORD}|-{_SHELL_WORD})"
)
"""An option of ``uv run`` or ``poetry run``; only the named ones take the next word."""

_PYTHON_COMMAND = (
    r"(?:^|[;&|]|(?<!\\)(?<!\\\r)\n|(?<![^\s;&|])(?:then|do|else)(?=\s))"
    rf"(?:{_GAP})?"
    rf"(?:[A-Za-z_][A-Za-z0-9_]*={_SHELL_WORD}{_GAP})*"
    rf"(?:(?:uv|poetry){_GAP}run{_GAP}(?:{_RUNNER_OPTION}{_GAP})*+)?"
    r"(?:[^\s;&|]+/)?python[0-9.]*"
    rf"(?:{_GAP}-(?:[BuOEIsq]+|[XW]{_GAP}{_SHELL_WORD}))*"
)
"""A command that starts a Python interpreter, up to its script or module.

A search tries this at every ``;``, ``&``, ``|``, new line and shell keyword. No part may
therefore read past the next of them, or a line that repeats one is read again from each.
"""


def run_invokes_python_script(run_cmd: str, rel: str) -> bool:
    """Return True iff a non-comment shell command executes ``rel`` through a Python interpreter."""
    body = re.sub(r"(?m)^[^\S\n]*#.*$", "", run_cmd)
    pattern = _PYTHON_COMMAND + _GAP + r'["\']?(?:\./)?' + re.escape(rel) + r'(?=["\'\s;&|]|$)'
    return bool(re.search(pattern, body))


_STAGE_LIST = r"stages\s*:\s*\["

CONVENTIONAL_HOOK_STAGE_RE = re.compile(
    rf"(?:{_STAGE_LIST}(?:(?!{_STAGE_LIST})[^\]])*\bcommit-msg\b|\bcommit-msg\b\s*(?:#|$))",
    re.IGNORECASE | re.MULTILINE,
)

CONVENTIONAL_SUBJECT_REGEX_RE = re.compile(
    r"\^(?:\(\?:|\()?(?:build|chore|ci|docs|feat|fix|perf|refactor|revert|security|style|test)"
    r"(?:\|(?:build|chore|ci|docs|feat|fix|perf|refactor|revert|security|style|test)){3,}",
    re.IGNORECASE,
)

_CORE_CONVENTIONAL_TYPES = frozenset(
    {
        "build",
        "chore",
        "ci",
        "docs",
        "feat",
        "fix",
        "perf",
        "refactor",
        "revert",
        "security",
        "style",
        "test",
    }
)

_CONV_TYPE_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]*$")


def _parse_inline_or_block_list(
    rest: str,
    lines: list[str],
    next_idx: int,
    prop_indent: int,
) -> tuple[list[str], int]:
    """Parse a YAML inline ``[a, b]`` list, scalar, or indented ``- item`` block sequence."""
    if rest:
        if rest.startswith("[") and rest.endswith("]"):
            items = [_unquote_yaml(part.strip()) for part in rest[1:-1].split(",")]
            return [item for item in items if item], next_idx
        scalar = _unquote_yaml(rest)
        return ([scalar] if scalar else []), next_idx
    items = []
    j = next_idx
    while j < len(lines):
        stripped = _strip_yaml_comment(lines[j])
        if not stripped.strip():
            j += 1
            continue
        ind = len(stripped) - len(stripped.lstrip(" "))
        content = stripped.lstrip(" ")
        if ind < prop_indent or (ind == prop_indent and not content.startswith("-")):
            break
        if content.startswith("-"):
            val = _unquote_yaml(content[1:].strip())
            if val:
                items.append(val)
        j += 1
    return items, j


@dataclass
class _Hook:
    """One parsed hook: its ``entry`` and the lower-cased ``stages`` it declares."""

    entry: str = ""
    stages: set[str] = field(default_factory=set)


def _consume_hook_property(
    hook: _Hook,
    content: str,
    lines: list[str],
    next_idx: int,
    prop_indent: int,
) -> int:
    kv = _split_yaml_kv(content)
    if kv is None:
        return next_idx
    key, rest = kv[0].lower(), kv[1]
    if key == "entry":
        if BLOCK_SCALAR_RE.fullmatch(rest):
            block, j = _skip_block_scalar(lines, next_idx, prop_indent)
            hook.entry = block.strip()
            return j
        hook.entry = _unquote_yaml(rest)
        return next_idx
    if key == "stages":
        items, j = _parse_inline_or_block_list(rest, lines, next_idx, prop_indent)
        hook.stages.update(item.lower() for item in items)
        return j
    if BLOCK_SCALAR_RE.fullmatch(rest):
        _, j = _skip_block_scalar(lines, next_idx, prop_indent)
        return j
    return next_idx


def _parse_hook_list(
    lines: list[str], start: int, hooks_indent: int
) -> tuple[list[tuple[str, set[str]]], int]:
    hooks: list[_Hook] = []
    idx = start
    dash_indent: int | None = None
    # A property line before the first item cannot occur: the first non-blank line starts the
    # list at its own dash, so it is always the current item's owner.
    current = _Hook()
    while idx < len(lines):
        stripped = _strip_yaml_comment(lines[idx])
        if not stripped.strip():
            idx += 1
            continue
        ind = len(stripped) - len(stripped.lstrip(" "))
        content = stripped.lstrip(" ")
        if dash_indent is None:
            if ind < hooks_indent or (ind == hooks_indent and not content.startswith("-")):
                break
            if not content.startswith("-"):
                break
            dash_indent = ind
        if ind < dash_indent or (ind == dash_indent and not content.startswith("-")):
            break
        if ind == dash_indent and content.startswith("-"):
            current = _Hook()
            hooks.append(current)
            after_dash = content[1:]
            if after_dash.strip():
                lead = len(after_dash) - len(after_dash.lstrip(" "))
                idx = _consume_hook_property(
                    current, after_dash.lstrip(" "), lines, idx + 1, dash_indent + 1 + lead
                )
            else:
                idx += 1
        else:
            idx = _consume_hook_property(current, content, lines, idx + 1, ind)
    return [(hook.entry, set(hook.stages)) for hook in hooks], idx


def _commit_msg_hook_entries(pre_commit_text: str) -> list[str]:
    """Return ``entry`` strings of ``repo: local`` pre-commit hooks declaring the ``commit-msg`` stage.

    The only caller has already refused a blank configuration.
    """
    lines = pre_commit_text.splitlines()
    entries: list[str] = []
    idx = 0
    while idx < len(lines):
        stripped = _strip_yaml_comment(lines[idx])
        if not stripped.strip():
            idx += 1
            continue
        ind = len(stripped) - len(stripped.lstrip(" "))
        if ind != 0:
            idx += 1
            continue
        kv = _split_yaml_kv(stripped)
        if kv is None:
            idx += 1
            continue
        key, rest = kv[0].lower(), kv[1]
        if key != "repos":
            if BLOCK_SCALAR_RE.fullmatch(rest):
                _, idx = _skip_block_scalar(lines, idx + 1, 0)
            else:
                idx += 1
            continue
        idx += 1
        repo_dash_indent: int | None = None
        current_repo = ""
        current_hooks: list[tuple[str, set[str]]] = []

        def _flush(repo_name: str, hooks: list[tuple[str, set[str]]]) -> None:
            if repo_name.lower() == "local":
                for entry, stages in hooks:
                    if "commit-msg" in stages and entry:
                        entries.append(entry)

        while idx < len(lines):
            r_stripped = _strip_yaml_comment(lines[idx])
            if not r_stripped.strip():
                idx += 1
                continue
            r_ind = len(r_stripped) - len(r_stripped.lstrip(" "))
            r_content = r_stripped.lstrip(" ")
            if repo_dash_indent is None:
                if r_ind == 0 and not r_content.startswith("-"):
                    break
                if not r_content.startswith("-"):
                    break
                repo_dash_indent = r_ind
            if r_ind < repo_dash_indent or (
                r_ind == repo_dash_indent and not r_content.startswith("-")
            ):
                break
            if r_ind == repo_dash_indent and r_content.startswith("-"):
                _flush(current_repo, current_hooks)
                current_repo = ""
                current_hooks = []
                after = r_content[1:]
                if after.strip():
                    lead = len(after) - len(after.lstrip(" "))
                    prop_ind = repo_dash_indent + 1 + lead
                    r_kv = _split_yaml_kv(after.lstrip(" "))
                    if r_kv is not None:
                        rk, rv = r_kv[0].lower(), r_kv[1]
                        if rk == "repo":
                            current_repo = _unquote_yaml(rv)
                            idx += 1
                        elif rk == "hooks":
                            parsed_hooks, idx = _parse_hook_list(lines, idx + 1, prop_ind)
                            current_hooks.extend(parsed_hooks)
                        elif BLOCK_SCALAR_RE.fullmatch(rv):
                            _, idx = _skip_block_scalar(lines, idx + 1, prop_ind)
                        else:
                            idx += 1
                    else:
                        idx += 1
                else:
                    idx += 1
                continue
            r_kv = _split_yaml_kv(r_content)
            if r_kv is not None:
                rk, rv = r_kv[0].lower(), r_kv[1]
                if rk == "repo":
                    current_repo = _unquote_yaml(rv)
                    idx += 1
                elif rk == "hooks":
                    parsed_hooks, idx = _parse_hook_list(lines, idx + 1, r_ind)
                    current_hooks.extend(parsed_hooks)
                elif BLOCK_SCALAR_RE.fullmatch(rv):
                    _, idx = _skip_block_scalar(lines, idx + 1, r_ind)
                else:
                    idx += 1
            else:
                idx += 1
        _flush(current_repo, current_hooks)
    return entries


def _entry_invokes_python_script(entry: str, rel: str) -> bool:
    """Return True iff a pre-commit hook ``entry`` runs ``rel`` via a Python interpreter.

    Parameters
    ----------
    entry : str
        The command. pre-commit splits it at any white space, so its line ends are spaces;
        a script that the entry hands to a shell keeps them. Both readings count.
    rel : str
        Path of the script.

    Returns
    -------
    bool
        Whether the entry runs the script by its path or as a module.
    """
    entry = f"{entry}\n{' '.join(entry.split())}"
    if run_invokes_python_script(entry, rel):
        return True
    # ``rel`` always ends in ``.py``: the only caller passes paths matched by TOOL_SCRIPT_RE.
    mod = rel[:-3].replace("/", ".")
    pattern = (
        _PYTHON_COMMAND + _GAP + "-m" + _GAP + r'["\']?' + re.escape(mod) + r'(?=["\'\s;&|]|$)'
    )
    return bool(re.search(pattern, entry))


def _extract_str_collection(node: ast.AST) -> frozenset[str] | None:
    """Extract a static collection of string literals from a tuple/list/set/dict/frozenset AST node."""
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        if all(isinstance(elt, ast.Constant) and isinstance(elt.value, str) for elt in node.elts):
            return frozenset(
                elt.value
                for elt in node.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            )
        return None
    if isinstance(node, ast.Dict):
        if node.keys and all(
            isinstance(k, ast.Constant) and isinstance(k.value, str) for k in node.keys
        ):
            return frozenset(
                k.value
                for k in node.keys
                if isinstance(k, ast.Constant) and isinstance(k.value, str)
            )
        return None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"frozenset", "set", "tuple", "list"}
        and len(node.args) == 1
        and not node.keywords
    ):
        return _extract_str_collection(node.args[0])
    return None


def _is_conventional_type_set(items: frozenset[str] | None) -> bool:
    """Return True iff ``items`` is a valid Conventional Commits type set (>=4 core types incl. feat & fix)."""
    if items is None or len(items) < 4:
        return False
    if not all(_CONV_TYPE_TOKEN_RE.fullmatch(tok) for tok in items):
        return False
    return {"feat", "fix"} <= items and len(items & _CORE_CONVENTIONAL_TYPES) >= 4


def _is_effective_branch(stmts: list[ast.stmt]) -> bool:
    """Return True iff ``stmts`` contains an executable statement beyond ``pass`` and literal expressions."""
    for stmt in stmts:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        return True
    return False


def _has_early_return_fallback(if_node: ast.If, parent_map: dict[ast.AST, ast.AST]) -> bool:
    """Return True iff ``if t in TYPES: return ...`` is followed by effective rejection statements."""
    if not any(isinstance(s, ast.Return) for s in if_node.body):
        return False
    # Every statement has a parent whose ``body`` is a statement list; an ``elif`` sits
    # in its parent's ``orelse`` instead and has no fallback after it.
    siblings: list[ast.stmt] = getattr(parent_map[if_node], "body", [])
    if if_node not in siblings:
        return False
    return _is_effective_branch(siblings[siblings.index(if_node) + 1 :])


def _script_enforces_conventional_commits(src: str) -> bool:
    """Return True iff ``src`` AST-defines a Conventional Commits type set and enforces membership."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return False
    type_vars: set[str] = set()
    parent_map: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent_map[child] = node
        if isinstance(node, ast.Assign):
            if _is_conventional_type_set(_extract_str_collection(node.value)):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        type_vars.add(target.id)
        elif (
            isinstance(node, ast.AnnAssign)
            and node.value is not None
            and isinstance(node.target, ast.Name)
            and _is_conventional_type_set(_extract_str_collection(node.value))
        ):
            type_vars.add(node.target.id)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1 or len(node.comparators) != 1:
            continue
        op = node.ops[0]
        if not isinstance(op, (ast.In, ast.NotIn)):
            continue
        rhs = node.comparators[0]
        rhs_ok = (isinstance(rhs, ast.Name) and rhs.id in type_vars) or _is_conventional_type_set(
            _extract_str_collection(rhs)
        )
        if not rhs_ok:
            continue
        cur: ast.AST = node
        negated = False
        while True:
            parent = parent_map.get(cur)
            if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not):
                negated = not negated
                cur = parent
                continue
            if isinstance(parent, ast.BoolOp):
                cur = parent
                continue
            break
        holder = parent_map.get(cur)
        reject_when_true = isinstance(op, ast.NotIn) ^ negated
        if isinstance(holder, ast.If) and cur is holder.test:
            if reject_when_true and _is_effective_branch(holder.body):
                return True
            if not reject_when_true and (
                _is_effective_branch(holder.orelse)
                or _has_early_return_fallback(holder, parent_map)
            ):
                return True
        elif (
            (isinstance(holder, ast.Assert) and cur is holder.test and not reject_when_true)
            or (isinstance(holder, ast.Return) and cur is holder.value)
            or (isinstance(holder, ast.IfExp) and cur is holder.test)
        ):
            return True
    return False


YAML_KV_RE = re.compile(r'^(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_.-]+))\s*:(?:\s+(.*)|\s*)$')

BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*$")


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1].isspace())
        ):
            return line[:idx].rstrip()
    return line.rstrip()


def _unquote_yaml(val: str) -> str:
    cleaned = val.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        return cleaned[1:-1].strip()
    return cleaned


def _split_yaml_kv(content: str) -> tuple[str, str] | None:
    match = YAML_KV_RE.match(content)
    if not match:
        return None
    key = match.group(1) or match.group(2) or match.group(3) or ""
    rest = (match.group(4) or "").strip()
    return key, rest


def _skip_block_scalar(lines: list[str], start: int, parent_indent: int) -> tuple[str, int]:
    collected: list[str] = []
    idx = start
    while idx < len(lines):
        raw = lines[idx]
        if not raw.strip():
            collected.append("")
            idx += 1
            continue
        if len(raw) - len(raw.lstrip(" ")) <= parent_indent:
            break
        collected.append(raw.lstrip(" "))
        idx += 1
    return "\n".join(collected), idx


def tool_enforces_conventional_commits(pre_commit: str, tool_scripts: Mapping[str, str]) -> bool:
    """Return whether a ``commit-msg`` hook runs a repository script that enforces Conventional types.

    Parameters
    ----------
    pre_commit : str
        Committed text of ``.pre-commit-config.yaml``.
    tool_scripts : Mapping[str, str]
        Committed text of each ``tools/*.py`` and ``scripts/*.py`` file, keyed by path.

    Returns
    -------
    bool
        Whether a ``commit-msg`` hook entry invokes one of those scripts and its syntax
        tree enforces a Conventional Commits type set.
    """
    if not tool_scripts or not pre_commit.strip():
        return False
    entries = _commit_msg_hook_entries(pre_commit)
    if not entries:
        return False
    for rel, src in tool_scripts.items():
        if not _TOOL_SCRIPT_RE.fullmatch(rel):
            continue
        if any(
            _entry_invokes_python_script(entry, rel) for entry in entries
        ) and _script_enforces_conventional_commits(src):
            return True
    return False
