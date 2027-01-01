# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the reader of scripts that Node runs
"""Read which commands and packages a script of Node starts."""

from __future__ import annotations

import pytest

from rigor_foundry.tier0_node_scripts import node_commands


@pytest.mark.parametrize(
    ("code", "commands"),
    [
        ('import { Application } from "typedoc";', ["typedoc"]),
        ("import 'knip/dist/cli.js';", ["knip"]),
        ('const { ESLint } = require("eslint");', ["eslint"]),
        ('const biome = await import("@biomejs/biome");', ["@biomejs/biome"]),
        ('import fs from "node:fs";\nimport { run } from "./run.mjs";', []),
        ('execSync("npm run lint", { stdio: "inherit" });', ["npm run lint"]),
        ("exec(`eslint . --fix`);", ["eslint . --fix"]),
        ('spawnSync("npx", ["eslint", "."]);', ["npx eslint ."]),
        ('await run("check", process.execPath, [npm, "run", "check"]);', ["node npm run check"]),
        ("execFileSync('git', ['log', '--grep=a|b', file.path,]);", ["git log --grep=a?b path"]),
        ('spawn("make", [\n  "check",\n]);', ["make check"]),
        ('// execSync("eslint .");\n/* import "knip"; */\n * from "typedoc"', []),
        ('const names = ["eslint", "knip"];', []),
        ('spawn("make", []);', ["make"]),
        ('spawn("make", [...targets]);', ["make targets"]),
        ("", []),
    ],
)
def test_the_commands_of_a_script_are_found(code: str, commands: list[str]) -> None:
    """A list of names is no command, and neither is a remark.

    Parameters
    ----------
    code : str
        The script.
    commands : list[str]
        What it starts.
    """
    assert [*node_commands(code)] == commands
