# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the core rows for TypeScript and JavaScript
"""Ask the core rows about repositories with TypeScript, JavaScript and their usual tools.

Every repository here is committed with Git and read through the audit's own view.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_core_languages import (
    evaluate_core_rows,
    out_of_scope_languages,
    unjudged_languages,
    unjudged_notes,
)
from rigor_foundry.tier0_javascript import LEFT_UNJUDGED, publishes_an_npm_library

TYPESCRIPT = {"web/rank.ts": "export const rank = 1;\n"}
JAVASCRIPT = {"web/rank.js": "export const rank = 1;\n"}
PYTHON = {"src/demo/rank.py": "RANK = 1\n"}
LIBRARY = {"web/package.json": json.dumps({"name": "demo", "version": "1.0.0"})}
PRIVATE = {"web/package.json": json.dumps({"name": "demo", "version": "1.0.0", "private": True})}

ASKED = ("C02", "C05", "C18", "C19", "C21", "C22", "C23", "C24", "C29", "C32", "C34")
"""The rows that know a tool for both languages, without the one about a package."""


def _configured(tool: str, text: str) -> dict[str, str]:
    """Return the settings of a tool in the file where it looks for them."""
    return {f"web/{tool}.config.mjs": f"export default {{ {text} }};\n"}


def _eslint(rules: str) -> dict[str, str]:
    """Return the settings of ESLint with some rules."""
    return _configured("eslint", f"rules: {{ {rules} }}")


def _hosted(commands: str) -> dict[str, str]:
    """Return a workflow with one job that runs the commands in the folder of the package."""
    lines = "".join(f"          {line}\n" for line in commands.split("\n"))
    return {
        ".github/workflows/ci.yml": "on: push\njobs:\n  web:\n    runs-on: ubuntu-26.04\n"
        f"    steps:\n      - working-directory: web\n        run: |\n{lines}"
    }


def _rows(root: Path, *parts: dict[str, str]) -> dict[str, str]:
    """Commit the files into a new repository and return its core rows."""
    files = {path: text for part in parts for path, text in part.items()}
    return {**evaluate_core_rows(release_view(root / "repository", files))}


PROPERTIES = {"web/test/rank.test.ts": 'import fc from "fast-check";\n'}
MODELS = {"web/test/rank.test.ts": "fc.modelRun(setup, commands);\n"}
SNAPSHOT = {"web/test/rank.test.ts": "expect(rank).toMatchSnapshot();\n"}
DOCUMENTED = '{"validation": {"notDocumented": true}, "treatWarningsAsErrors": true}\n'


@pytest.mark.parametrize("source", [TYPESCRIPT, JAVASCRIPT], ids=["typescript", "javascript"])
@pytest.mark.parametrize(
    ("row", "commands", "files"),
    [
        ("C02", "npx vitest run", PROPERTIES),
        ("C02", "node --test --test-concurrency=1", PROPERTIES),
        ("C05", "npx stryker run", {}),
        ("C05", "pnpm dlx @stryker-mutator/core@9.1.0 run", {}),
        ("C08", "npx --yes @microsoft/api-extractor@7 run", LIBRARY),
        ("C08", "npx publint", LIBRARY),
        ("C08", "npx @arethetypeswrong/cli --pack .", LIBRARY),
        ("C18", "npx depcruise src", {}),
        ("C18", "npx eslint .", _eslint('"boundaries/element-types": ["error", {}]')),
        ("C19", "npx knip", {}),
        ("C19", "node_modules/.bin/depcheck", {}),
        ("C21", "npx vitest run --sequence.shuffle", {}),
        ("C21", "npx vitest run", _configured("vitest", "sequence: { shuffle: true }")),
        ("C21", "npx vitest run", _configured("vite", "shuffle: { tests: true }")),
        ("C21", "npx jest --randomize", {}),
        ("C21", "npx jest", _configured("jest", "randomize: true")),
        ("C21", "node --test --test-randomize", {}),
        ("C22", "npx eslint .", _eslint("complexity: ['error', 10]")),
        ("C22", "npx eslint .", _eslint('"sonarjs/cognitive-complexity": 2')),
        (
            "C22",
            "npx @biomejs/biome ci",
            {"web/biome.json": '{"noExcessiveCognitiveComplexity": {"level": "error"}}\n'},
        ),
        (
            "C22",
            "npx biome ci --error-on-warnings",
            {"web/biome.jsonc": '{"noExcessiveCognitiveComplexity": "warn"}\n'},
        ),
        ("C23", "npx eslint .", _eslint('"jsdoc/require-jsdoc": [\n "error",\n {} ]')),
        ("C23", "npx eslint .", _eslint("...jsdoc.configs['flat/recommended-error'].rules")),
        ("C23", "npx typedoc", {"web/typedoc.json": DOCUMENTED}),
        ("C24", "npx knip", {}),
        ("C24", "npx ts-prune --error", {}),
        ("C29", "npx eslint . --max-warnings=0", {}),
        ("C29", "npx eslint . --max-warnings 0", {}),
        ("C29", "npx biome check --error-on-warnings .", {}),
        ("C32", "npx vitest run", MODELS),
        ("C34", "npx vitest run", SNAPSHOT),
    ],
)
def test_a_tool_that_a_hosted_job_starts_meets_its_row(
    tmp_path: Path, source: dict[str, str], row: str, commands: str, files: dict[str, str]
) -> None:
    """The same files with a job that starts nothing leave the row open.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    source : dict[str, str]
        The source, in one of the two languages.
    row : str
        The row.
    commands : str
        What the job runs.
    files : dict[str, str]
        The settings, the tests or the package.
    """
    assert _rows(tmp_path / "met", source, files, _hosted(commands))[row] == "y"
    idle = _rows(tmp_path / "idle", source, files, _hosted("npm ci"))[row]
    assert idle == ("check" if row in {"C32", "C34"} else "gap")


@pytest.mark.parametrize(
    ("row", "commands", "files"),
    [
        ("C02", "npx vitest run", {}),
        ("C02", "npx tsc", PROPERTIES),
        ("C05", "npx stryker init", {}),
        ("C08", "npx api-extractor run --local", LIBRARY),
        ("C18", "npx eslint .", _eslint('"boundaries/element-types": ["warn", {}]')),
        ("C21", "npx vitest run --sequence.shuffle=false", {}),
        ("C21", "npx vitest run", _configured("vitest", "sequence: { shuffle: false }")),
        ("C21", "npx jest", _configured("vitest", "sequence: { shuffle: true }")),
        ("C22", "npx eslint .", _eslint("complexity: 'off'")),
        ("C22", "npx eslint .", _eslint("\n// complexity: 'error'\n")),
        (
            "C22",
            "npx biome ci",
            {"web/biome.json": '{"noExcessiveCognitiveComplexity": {"level": "warn"}}\n'},
        ),
        ("C23", "npx typedoc", {"web/typedoc.json": '{"treatWarningsAsErrors": true}\n'}),
        ("C29", "npx eslint .", {}),
        ("C29", "npx eslint . --max-warnings 10", {}),
        ("C29", "npx eslint . || true; echo --max-warnings 0", {}),
    ],
)
def test_a_tool_that_refuses_nothing_leaves_the_row_open(
    tmp_path: Path, row: str, commands: str, files: dict[str, str]
) -> None:
    """A tool that only warns, writes its own record or is told not to do it proves nothing.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    row : str
        The row.
    commands : str
        What the job runs.
    files : dict[str, str]
        The settings, the tests or the package.
    """
    assert _rows(tmp_path, TYPESCRIPT, files, _hosted(commands))[row] == "gap"


def test_a_tool_is_found_through_scripts(tmp_path: Path) -> None:
    """A script of the package starts a script of Node, and that one uses TypeDoc.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    package = {"web/package.json": json.dumps({"scripts": {"docs": "node scripts/docs.mjs"}})}
    script = {"web/scripts/docs.mjs": 'import { Application } from "typedoc";\n'}
    settings = {"web/typedoc.json": DOCUMENTED}
    rows = _rows(tmp_path, TYPESCRIPT, package, script, settings, _hosted("npm run docs"))
    assert rows["C23"] == "y"


@pytest.mark.parametrize(
    ("manifest", "published"),
    [
        ('{"name": "demo", "version": "1.0.0"}', True),
        ('{"name": "demo", "version": "1.0.0", "private": false}', True),
        ("{", True),
        ('{"name": "demo", "version": "1.0.0", "private": true}', False),
        ('{"name": "demo", "version": "1.0.0", "engines": {"vscode": "^1.125.0"}}', False),
        ('{"name": "demo"}', False),
        ("[]", False),
    ],
)
def test_only_a_package_that_others_import_is_a_library(
    tmp_path: Path, manifest: str, published: bool
) -> None:
    """An extension of an editor and a private package have no interface for others.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    manifest : str
        The ``package.json``.
    published : bool
        Whether npm would publish a library.
    """
    view = release_view(
        tmp_path / "repository",
        {
            **TYPESCRIPT,
            "web/package.json": manifest,
            ".github/check/package.json": '{"name": "check", "version": "1.0.0"}',
            "web/node_modules/a/package.json": '{"name": "a", "version": "1.0.0"}',
        },
    )
    assert publishes_an_npm_library(view.committed) is published
    rows = evaluate_core_rows(view)
    reasons = out_of_scope_languages(view, rows)
    assert (rows["C08"] == "gap") is published
    assert ("C08" in reasons) is (not published and rows["C08"] != "n/a")


def test_each_language_needs_its_own_tool(tmp_path: Path) -> None:
    """Without a project table Python's tool does not answer for TypeScript, and with one it says so.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    random = {"Makefile": "test:\n\tpytest -p pytest-randomly\n"}
    shuffled = _hosted("npx vitest run --sequence.shuffle")
    project = {"pyproject.toml": '[project]\nname = "demo"\nrequires-python = ">=3.12"\n'}
    assert _rows(tmp_path / "one", PYTHON, TYPESCRIPT, random)["C21"] == "gap"
    assert _rows(tmp_path / "other", PYTHON, TYPESCRIPT, shuffled)["C21"] == "gap"
    assert _rows(tmp_path / "both", PYTHON, TYPESCRIPT, random, shuffled)["C21"] == "y"
    for name, job, left in (("idle", {}, ("typescript",)), ("runs", shuffled, ())):
        files = {**project, **PYTHON, **TYPESCRIPT, **random, **job}
        view = release_view(tmp_path / name / "repository", files)
        rows = evaluate_core_rows(view)
        assert rows["C21"] == "y"
        assert unjudged_languages(view, rows).get("C21", ()) == left


def test_rows_without_a_usual_tool_say_why_they_are_silent(tmp_path: Path) -> None:
    """Only the three rows have the note, and only beside source in one of the languages.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    view = release_view(tmp_path / "web" / "repository", TYPESCRIPT | PRIVATE)
    rows = evaluate_core_rows(view)
    assert {rows[row] for row in ("C07", "C20", "C31")} == {"check"}
    assert unjudged_notes(view, rows) == dict.fromkeys(("C07", "C20", "C31"), LEFT_UNJUDGED)
    assert {row: rows[row] for row in ASKED} == {
        **dict.fromkeys(ASKED, "gap"),
        **dict.fromkeys(("C32", "C34"), "check"),
    }
    other = release_view(tmp_path / "python" / "repository", PYTHON)
    assert unjudged_notes(other, evaluate_core_rows(other)) == {}
