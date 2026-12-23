# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 workflow structure
"""Read GitHub Actions workflow structure with the standard library only.

Ported from the ecosystem's reviewed reference checker (sha256 ``78c962c9…``),
unchanged but for folded ``run: >`` blocks, whose lines are joined as YAML joins them.
It parses the explicit indentation of a workflow: its triggers, top-level and job
permissions, jobs, steps, the actions steps use and their ``run:`` scripts. YAML
anchors, aliases and merge keys are not expanded, so a workflow that hides
``permissions:`` or ``uses:`` behind them fails closed. The module stays
AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid modules, by the rights holder's
decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .tier0_view import Tier0View

YAML_KV_RE = re.compile(r'^(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_.-]+))\s*:(?:\s+(.*)|\s*)$')


BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*$")


_SHORTHAND_RUN_RE = re.compile(r"^\s*(?:-\s*)?run\s*:", re.IGNORECASE)


@dataclass
class WorkflowStep:
    """One step of a workflow job: its action, its script and its ``with`` keys."""

    uses: str = ""
    run: str = ""
    with_keys: set[str] = field(default_factory=set)


@dataclass
class WorkflowJob:
    """One workflow job: a reusable workflow it calls, its permissions and its steps."""

    uses: str = ""
    permissions: dict[str, str] | str | None = None
    steps: list[WorkflowStep] = field(default_factory=list)


@dataclass
class Workflow:
    """The triggers, top-level permissions and jobs of one workflow file."""

    triggers: set[str] = field(default_factory=set)
    permissions: dict[str, str] | str | None = None
    jobs: dict[str, WorkflowJob] = field(default_factory=dict)


def _strip_yaml_comment(line: str) -> str:
    """Return ``line`` without a trailing comment outside quotes."""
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
    """Return a scalar without its surrounding quotes."""
    cleaned = val.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        return cleaned[1:-1].strip()
    return cleaned


def _split_yaml_kv(content: str) -> tuple[str, str] | None:
    """Split one ``key: value`` line, or return ``None``."""
    match = YAML_KV_RE.match(content)
    if not match:
        return None
    key = match.group(1) or match.group(2) or match.group(3) or ""
    rest = (match.group(4) or "").strip()
    return key, rest


def _skip_block_scalar(
    lines: list[str], start: int, parent_indent: int, header: str = "|"
) -> tuple[str, int]:
    """Return a block scalar's text and the index of the line after it.

    Parameters
    ----------
    lines : list[str]
        Every line of the file.
    start : int
        The line after the block's header.
    parent_indent : int
        Indentation of the key; the block ends at the next text that is not deeper.
    header : str, default="|"
        ``|`` keeps every line. ``>`` folds as YAML does: between two lines at the block's
        own indentation stands a space, or one new line for each empty line there.

    Returns
    -------
    tuple[str, int]
        The text without indentation and closing empty lines, and the index of the first line
        behind the block.
    """
    parts: list[str] = []
    base = -1
    blanks = 0
    foldable = False
    idx = start
    while idx < len(lines):
        raw = lines[idx]
        text = raw.lstrip(" ") if raw.strip() else ""
        indent = len(raw) - len(text)
        if text and indent <= parent_indent:
            break
        idx += 1
        if not text:
            blanks += 1
            continue
        base = indent if base < 0 else base
        before, foldable = foldable, header.startswith(">") and indent == base
        parts.append(("\n" * blanks or " ") if before and foldable else "\n" * (blanks + 1))
        parts.append(text)
        blanks = 0
    return "".join(parts)[1:], idx


def _parse_permissions_block(
    inline_rest: str, lines: list[str], start: int, key_indent: int
) -> tuple[dict[str, str] | str, int]:
    """Parse a ``permissions:`` value: flow mapping, scalar or block mapping."""
    if inline_rest.startswith("{") and inline_rest.endswith("}"):
        inner = inline_rest[1:-1].strip()
        parsed_flow: dict[str, str] = {}
        if inner:
            for part in inner.split(","):
                kv = _split_yaml_kv(part.strip())
                if kv is not None:
                    parsed_flow[kv[0].lower()] = _unquote_yaml(kv[1]).lower()
        return parsed_flow, start
    if inline_rest:
        return _unquote_yaml(inline_rest).lower(), start
    perms: dict[str, str] = {}
    idx = start
    while idx < len(lines):
        stripped = _strip_yaml_comment(lines[idx])
        if not stripped.strip():
            idx += 1
            continue
        ind = len(stripped) - len(stripped.lstrip(" "))
        if ind <= key_indent:
            break
        kv = _split_yaml_kv(stripped.lstrip(" "))
        if kv is not None:
            perms[kv[0].lower()] = _unquote_yaml(kv[1]).lower()
        idx += 1
    return perms, idx


def _parse_on_block(
    inline_rest: str, lines: list[str], start: int, key_indent: int
) -> tuple[set[str], int]:
    """Parse an ``on:`` value into its trigger names."""
    if inline_rest.startswith("[") and inline_rest.endswith("]"):
        return {
            _unquote_yaml(item).lower() for item in inline_rest[1:-1].split(",") if item.strip()
        }, start
    if inline_rest:
        return {_unquote_yaml(inline_rest).lower()}, start
    triggers: set[str] = set()
    child_indent: int | None = None
    idx = start
    while idx < len(lines):
        stripped = _strip_yaml_comment(lines[idx])
        if not stripped.strip():
            idx += 1
            continue
        ind = len(stripped) - len(stripped.lstrip(" "))
        if ind <= key_indent:
            break
        if child_indent is None:
            child_indent = ind
        if ind == child_indent:
            content = stripped.lstrip(" ")
            if content.startswith("-"):
                item = _unquote_yaml(content[1:].strip()).lower()
                if item:
                    triggers.add(item)
            else:
                kv = _split_yaml_kv(content)
                if kv is not None:
                    triggers.add(kv[0].lower())
        idx += 1
    return triggers, idx


def _consume_step_property(
    step: WorkflowStep, content: str, lines: list[str], next_idx: int, prop_indent: int
) -> int:
    """Apply one step property to ``step`` and return the next line index."""
    kv = _split_yaml_kv(content)
    if kv is None:
        return next_idx
    key, rest = kv[0].lower(), kv[1]
    if key == "uses":
        step.uses = _unquote_yaml(rest)
        return next_idx
    if key == "run":
        if BLOCK_SCALAR_RE.fullmatch(rest):
            block, j = _skip_block_scalar(lines, next_idx, prop_indent, rest)
            step.run = f"{step.run}\n{block}".strip() if step.run else block
            return j
        step.run = _unquote_yaml(rest)
        return next_idx
    if key == "with":
        if rest.startswith("{") and rest.endswith("}"):
            for part in rest[1:-1].split(","):
                w_kv = _split_yaml_kv(part.strip())
                if w_kv is not None:
                    step.with_keys.add(w_kv[0].lower())
            return next_idx
        j = next_idx
        while j < len(lines):
            stripped = _strip_yaml_comment(lines[j])
            if not stripped.strip():
                j += 1
                continue
            w_ind = len(stripped) - len(stripped.lstrip(" "))
            if w_ind <= prop_indent:
                break
            w_kv = _split_yaml_kv(stripped.lstrip(" "))
            if w_kv is not None:
                step.with_keys.add(w_kv[0].lower())
                if BLOCK_SCALAR_RE.fullmatch(w_kv[1]):
                    _, j = _skip_block_scalar(lines, j + 1, w_ind)
                    continue
            j += 1
        return j
    if BLOCK_SCALAR_RE.fullmatch(rest):
        _, j = _skip_block_scalar(lines, next_idx, prop_indent)
        return j
    return next_idx


def _parse_steps_block(
    lines: list[str], start: int, steps_indent: int
) -> tuple[list[WorkflowStep], int]:
    """Parse a ``steps:`` sequence and return it with the next line index."""
    steps: list[WorkflowStep] = []
    idx = start
    dash_indent: int | None = None
    # The first line read is always a dash, which replaces this placeholder.
    current = WorkflowStep()
    while idx < len(lines):
        stripped = _strip_yaml_comment(lines[idx])
        if not stripped.strip():
            idx += 1
            continue
        ind = len(stripped) - len(stripped.lstrip(" "))
        content = stripped.lstrip(" ")
        if dash_indent is None:
            if ind < steps_indent or (ind == steps_indent and not content.startswith("-")):
                break
            if not content.startswith("-"):
                break
            dash_indent = ind
        if ind < dash_indent or (ind == dash_indent and not content.startswith("-")):
            break
        if ind == dash_indent and content.startswith("-"):
            current = WorkflowStep()
            steps.append(current)
            after_dash = content[1:]
            if after_dash.strip():
                lead = len(after_dash) - len(after_dash.lstrip(" "))
                idx = _consume_step_property(
                    current, after_dash.lstrip(" "), lines, idx + 1, dash_indent + 1 + lead
                )
            else:
                idx += 1
        else:
            idx = _consume_step_property(current, content, lines, idx + 1, ind)
    return steps, idx


def _parse_jobs_block(
    lines: list[str], start: int, jobs_indent: int
) -> tuple[dict[str, WorkflowJob], int]:
    """Parse a ``jobs:`` mapping and return it with the next line index."""
    jobs: dict[str, WorkflowJob] = {}
    idx = start
    job_indent: int | None = None
    prop_indent: int | None = None
    current_job: WorkflowJob | None = None
    while idx < len(lines):
        stripped = _strip_yaml_comment(lines[idx])
        if not stripped.strip():
            idx += 1
            continue
        ind = len(stripped) - len(stripped.lstrip(" "))
        if ind <= jobs_indent:
            break
        content = stripped.lstrip(" ")
        if job_indent is None:
            job_indent = ind
        if ind == job_indent:
            kv = _split_yaml_kv(content)
            if kv is not None:
                current_job = WorkflowJob()
                jobs[kv[0]] = current_job
                prop_indent = None
            idx += 1
            continue
        if current_job is None:
            idx += 1
            continue
        if prop_indent is None:
            prop_indent = ind
        if ind != prop_indent:
            idx += 1
            continue
        kv = _split_yaml_kv(content)
        if kv is None:
            idx += 1
            continue
        key, rest = kv[0].lower(), kv[1]
        if key == "uses":
            current_job.uses = _unquote_yaml(rest)
            idx += 1
        elif key == "permissions":
            current_job.permissions, idx = _parse_permissions_block(rest, lines, idx + 1, ind)
        elif key == "steps":
            current_job.steps, idx = _parse_steps_block(lines, idx + 1, ind)
        elif BLOCK_SCALAR_RE.fullmatch(rest):
            _, idx = _skip_block_scalar(lines, idx + 1, ind)
        else:
            idx += 1
    return jobs, idx


def parse_workflow(text: str) -> Workflow:
    """Parse explicit indentation-based GitHub Actions workflow structure using Python stdlib only.

    Note (fail-closed subset): YAML anchors (``&anchor``), aliases (``*alias``), and merge keys (``<<:``) are not
    expanded; workflows that rely on YAML anchor/alias indirection for ``permissions:`` or ``uses:`` intentionally
    fail closed as ``gap`` on R02.
    """
    wf = Workflow()
    lines = text.splitlines()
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
        if key == "on":
            wf.triggers, idx = _parse_on_block(rest, lines, idx + 1, 0)
        elif key == "permissions":
            wf.permissions, idx = _parse_permissions_block(rest, lines, idx + 1, 0)
        elif key == "jobs":
            wf.jobs, idx = _parse_jobs_block(lines, idx + 1, 0)
        elif BLOCK_SCALAR_RE.fullmatch(rest):
            _, idx = _skip_block_scalar(lines, idx + 1, 0)
        else:
            idx += 1
    return wf


def workflow_map(view: Tier0View) -> dict[str, str]:
    """Return each workflow file's text, or the workflow text split into its YAML documents."""
    if view.workflows:
        return dict(view.workflows)
    if not view.wf.strip():
        return {}
    chunks = [chunk for chunk in re.split(r"(?m)^---\s*$", view.wf) if chunk.strip()]
    return {f".github/workflows/_doc_{idx}.yml": chunk for idx, chunk in enumerate(chunks)}


def workflow_run_blocks(view: Tier0View) -> list[str]:
    """Return every step ``run:`` script body from parsed workflow jobs (or shorthand step snippets).

    The recipes that the workflows run through Make follow as one more body.
    """
    runs = [view.recipes] if view.recipes else []
    for text in workflow_map(view).values():
        parsed = parse_workflow(text)
        if parsed.jobs:
            for job in parsed.jobs.values():
                for step in job.steps:
                    if step.run:
                        runs.append(step.run)
            continue
        if re.search(r"(?im)^jobs\s*:", text):
            continue
        lines = text.splitlines()
        idx = 0
        while idx < len(lines):
            stripped = _strip_yaml_comment(lines[idx])
            if _SHORTHAND_RUN_RE.match(stripped):
                ind = len(stripped) - len(stripped.lstrip(" "))
                content = stripped.lstrip(" ")
                if content.startswith("-"):
                    after = content[1:]
                    lead = len(after) - len(after.lstrip(" "))
                    prop_ind = ind + 1 + lead
                    content = after.lstrip(" ")
                else:
                    prop_ind = ind
                step = WorkflowStep()
                idx = _consume_step_property(step, content, lines, idx + 1, prop_ind)
                if step.run:
                    runs.append(step.run)
            else:
                idx += 1
    return runs
