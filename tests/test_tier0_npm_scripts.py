# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the scripts that a workflow runs through npm
"""Follow what commands run through the scripts of committed packages."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_hosted_commands import hosted_commands
from rigor_foundry.tier0_npm_scripts import NpmPackage, npm_packages, npm_scripts_run_by

PACKAGES = {
    ".": NpmPackage("whole", {"all": "pnpm -r run lint", "soft": "eslint . || true"}),
    "web": NpmPackage(
        "web",
        {
            "lint": "eslint . --max-warnings=0",
            "pretest": "npm run lint",
            "test": "vitest run",
            "posttest": "node scripts/after.mjs",
            "ring": "npm run ring",
            "run": "echo run",
        },
    ),
    "packages/a": NpmPackage("@demo/a", {"lint": "biome ci"}),
}
LINT = "cd web\neslint . --max-warnings=0"
WHOLE_TEST = ["cd web\nvitest run", "cd web\nnpm run lint", "cd web\nnode scripts/after.mjs", LINT]


@pytest.mark.parametrize(
    ("commands", "started"),
    [
        ("cd web && npm run lint", [LINT]),
        ("cd web\nnpm run lint -- --quiet", [f"{LINT} --quiet"]),
        ("cd web; npm test", WHOLE_TEST),
        ("npm --prefix web t", WHOLE_TEST),
        ("npm test --prefix=web", WHOLE_TEST),
        ("npm run-script lint -w web", [LINT]),
        ("npm run lint --workspaces", [LINT, "cd packages/a\nbiome ci"]),
        ('cd "$GITHUB_WORKSPACE/web" && sudo xvfb-run -a npm run lint', [LINT]),
        ("cd ${{ github.workspace }}/web\nnpm run lint", [LINT]),
        ("(cd web; npm ci)\nnpm run lint", []),
        ("(cd web && true); cd web && npm run lint)\nnpm run lint", [LINT]),
        ("cd web\nnpm exec -- knip --strict", ["cd web\nknip --strict"]),
        ("cd web\nnpm run ring", ["cd web\nnpm run ring"]),
        ("pnpm -C web test --run", ["cd web\nvitest run --run"]),
        ("pnpm --dir web run lint", [LINT]),
        ("corepack pnpm --filter web lint", [LINT]),
        ("pnpm --filter '@demo/*' run lint", ["cd packages/a\nbiome ci"]),
        ("pnpm --filter ./packages/a... run lint", ["cd packages/a\nbiome ci"]),
        ("pnpm --filter nobody run lint", []),
        ("pnpm run all", ["cd .\npnpm -r run lint", LINT, "cd packages/a\nbiome ci"]),
        ("cd web\npnpm exec vitest --run", ["cd web\nvitest --run"]),
        ("cd web\npnpm vitest run -- --bail", ["cd web\nvitest run -- --bail"]),
        ("yarn --cwd web lint", [LINT]),
        ("bun run --cwd web lint", [LINT]),
        ("cd web\nbun x knip", ["cd web\nknip"]),
        ("npm run soft", ["cd .\n"]),
        ("cd web && npm run", []),
        ("cd web && npm run nothing", []),
        ("cd elsewhere && npm test", []),
        ("cd web && npm lint", []),
        ("cd web && npm ci --ignore-scripts", []),
        ("cd web && pnpm install --frozen-lockfile", []),
        ("cd web && pnpm --version", []),
        ("npm", []),
        ("cd web && echo npm test", []),
        ("cd web && grep npm test", []),
    ],
)
def test_a_command_starts_the_scripts_that_it_names(commands: str, started: list[str]) -> None:
    """The folder, the chosen packages and the arguments decide what runs.

    Parameters
    ----------
    commands : str
        What a job runs.
    started : list[str]
        The folder and the text of each script, in the order in which they are found.
    """
    assert npm_scripts_run_by(commands, PACKAGES) == "\n".join(started)


def test_only_well_formed_manifests_of_the_repository_have_scripts(tmp_path: Path) -> None:
    """A vendored package is not read, and a broken or a strange manifest has no script.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    view = release_view(
        tmp_path / "repository",
        {
            "package.json": json.dumps({"name": "demo", "scripts": {"a": "b", "c": 1}}),
            "broken/package.json": "{",
            "listed/package.json": "[]",
            "odd/package.json": json.dumps({"scripts": ["a"]}),
            "web/node_modules/x/package.json": json.dumps({"scripts": {"a": "b"}}),
        },
    )
    assert npm_packages(view.committed) == {
        ".": NpmPackage("demo", {"a": "b"}),
        "broken": NpmPackage("", {}),
        "listed": NpmPackage("", {}),
        "odd": NpmPackage("", {}),
    }


def test_a_job_runs_what_its_scripts_start(tmp_path: Path) -> None:
    """A script of a package starts Make, a script of Node and another package from there.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    scripts = {"test": "make -C .. check && node scripts/run.mjs", "lint": "eslint ."}
    view = release_view(
        tmp_path / "repository",
        {
            ".github/workflows/ci.yml": "on: push\njobs:\n  web:\n    runs-on: ubuntu-26.04\n"
            "    defaults:\n      run:\n        working-directory: web\n"
            "    steps:\n      - run: npm test\n",
            "web/package.json": json.dumps({"scripts": scripts}),
            "web/scripts/run.mjs": 'import { spawnSync } from "node:child_process";\n'
            'spawnSync(process.execPath, [npm, "run", "lint"]);\n',
            "tools/run.mjs": 'import "knip";\n',
        },
    )
    lines = hosted_commands(view).split("\n")
    assert "node scripts/run.mjs" in lines[2]
    assert "eslint ." in lines
    assert "knip" not in lines
