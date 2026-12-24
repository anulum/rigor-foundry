# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of measured adapter locks
"""State real runs with the commands, change the host, and see the difference named."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from tool_environment_support import install, make_environment

from rigor_foundry.adapter_locking import parse_tool_runs
from rigor_foundry.adapter_statement import parse_adapter_statement
from rigor_foundry.cli import main
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_assessment import parse_adapter_locks

COMMIT = "c" * 40


@dataclass(frozen=True)
class Host:
    """A host with both gate tools installed and the document of their runs."""

    root: Path

    @property
    def runs(self) -> dict[str, Any]:
        """Return the runs of both tools."""
        rigor, scanner = self.root / "rigor", self.root / "scanner"
        return {
            "schema_version": "rigor.standards.tool-runs.v1",
            "runs": [
                {
                    "adapter_id": "rigor-gate",
                    "environment": str(rigor),
                    "argv": [
                        str(rigor / "bin" / "rigor"),
                        "standards-audit",
                        "--repository",
                        "/checkout",
                        "--registry",
                        str(self.root / "registry.json"),
                        "--pack",
                        str(self.root / "pack.json"),
                        "--kind",
                        "flagship",
                    ],
                },
                {
                    "adapter_id": "ordinantia-scanner",
                    "environment": str(scanner),
                    "argv": ["ordinantia", "scan-evidence", "--root", "/checkout", "--json"],
                },
            ],
        }

    def write_runs(self, document: dict[str, Any]) -> None:
        """Write the document of the runs."""
        (self.root / "runs.json").write_text(json.dumps(document), encoding="utf-8")

    def state(self, adapter: str, revision: str = COMMIT) -> int:
        """Write the statement of one tool."""
        return main(
            [
                *("adapter-statement", "--runs", str(self.root / "runs.json")),
                *("--adapter", adapter, "--revision", revision),
                *("--out", str(self.root / f"{adapter}.json")),
            ]
        )

    def lock(self, *adapters: str) -> int:
        """Check the statements of some tools and write their locks."""
        stated = [
            word
            for adapter in adapters
            for word in ("--statement", str(self.root / f"{adapter}.json"))
        ]
        runs = str(self.root / "runs.json")
        return main(["adapter-locks", "--runs", runs, *stated, "--out", str(self.locks)])

    @property
    def locks(self) -> Path:
        """Return the path of the locks."""
        return self.root / "locks.json"


BOTH = ("rigor-gate", "ordinantia-scanner")


@pytest.fixture
def host(tmp_path: Path) -> Host:
    """Return a host whose two statements are written."""
    made = Host(tmp_path)
    install(
        make_environment(tmp_path / "rigor"),
        "rigor-foundry",
        "1.1.0",
        {"rigor_foundry/__init__.py": ""},
        scripts=("rigor",),
    )
    install(make_environment(tmp_path / "scanner"))
    for name in ("registry.json", "pack.json"):
        (tmp_path / name).write_text("{}\n", encoding="utf-8")
    made.write_runs(made.runs)
    assert [made.state(adapter) for adapter in BOTH] == [0, 0]
    return made


def test_statements_that_hold_are_locked(host: Host, capsys: pytest.CaptureFixture[str]) -> None:
    """The locks hold the digests of the statements, and they are written once."""
    assert host.lock(*BOTH) == 0
    locks = {lock.adapter_id: lock for lock in parse_adapter_locks(host.locks.read_bytes()).locks}
    assert {name: lock.version for name, lock in locks.items()} == {
        "ordinantia-scanner": "0.1.0",
        "rigor-gate": "1.1.0",
    }
    for name, lock in locks.items():
        stated = parse_adapter_statement((host.root / f"{name}.json").read_bytes())
        assert stated.lock() == lock
    assert json.loads(capsys.readouterr().out)["adapters"] == {
        name: lock.adapter_digest for name, lock in locks.items()
    }
    statement = json.loads((host.root / "rigor-gate.json").read_bytes())
    assert statement["made_by"]["revision"] == COMMIT
    git = Path(GitRunner().provenance.resolved_path).name
    assert [item["name"] for item in statement["environment"]["programs"]] == [git]
    assert host.lock(*BOTH) == 2


def _scanner_folder(host: Host) -> Path:
    """Return the scanner's installation folder."""
    return next((host.root / "scanner").glob("lib/python*/site-packages"))


def _reinstall(host: Host) -> None:
    """Install a scanner with other rules, with a RECORD that agrees."""
    files = {"ordinantia/__init__.py": "", "ordinantia/scanner.py": "RULES = 0\n"}
    install(_scanner_folder(host), files=files)


def _add_path_file(host: Host) -> None:
    """Add a file that runs at every start."""
    (_scanner_folder(host) / "start.pth").write_text("import os\n", encoding="utf-8")


def _other_registry(host: Host) -> None:
    """Change a rule file after the statement was written."""
    (host.root / "registry.json").write_text("[]\n", encoding="utf-8")


def _other_command(host: Host) -> None:
    """Say that the audit ran as a dry run for another kind."""
    document = host.runs
    argv = document["runs"][0]["argv"]
    argv[-1] = "member"
    host.write_runs(
        {
            **document,
            "runs": [{**document["runs"][0], "argv": [*argv, "--dry-run"]}, document["runs"][1]],
        }
    )


@pytest.mark.parametrize(
    ("change", "named"),
    [
        (
            _reinstall,
            [
                "ordinantia-scanner: environment.distributions.[ordinantia].sha256 is",
                "ordinantia-scanner: executable.files.[ordinantia/scanner.py].sha256 is",
            ],
        ),
        (_add_path_file, ["ordinantia-scanner: environment.unlisted.[start.pth] is absent in"]),
        (_other_registry, ["rigor-gate: config.files.[1].sha256 is"]),
        (
            _other_command,
            [
                "rigor-gate: command.argv.[--dry-run] is absent in the statement, --dry-run on",
                "rigor-gate: command.argv.[--kind flagship] is flagship in the statement, absent",
                "rigor-gate: command.argv.[--kind member] is absent in the statement, member on",
            ],
        ),
    ],
)
def test_a_difference_is_named_and_leaves_no_locks(
    host: Host,
    capsys: pytest.CaptureFixture[str],
    change: Callable[[Host], None],
    named: list[str],
) -> None:
    """What ran is not what was stated, so nothing is locked."""
    change(host)
    capsys.readouterr()
    assert host.lock(*BOTH) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["locks"] is None
    assert len(result["differences"]) == len(named)
    for text, start in zip(result["differences"], named, strict=True):
        assert text.startswith(start)
    assert not host.locks.exists()


def test_every_run_has_one_statement(host: Host, capsys: pytest.CaptureFixture[str]) -> None:
    """A tool that says nothing, twice or without a run gets no lock."""
    capsys.readouterr()

    def differences(*adapters: str) -> list[str]:
        assert host.lock(*adapters) == 1
        found: list[str] = json.loads(capsys.readouterr().out)["differences"]
        return found

    assert differences("rigor-gate") == ["ordinantia-scanner has no statement"]
    assert differences(*BOTH, "rigor-gate") == ["rigor-gate has two statements"]
    host.write_runs({**host.runs, "runs": host.runs["runs"][:1]})
    assert differences(*BOTH) == ["ordinantia-scanner has a statement but no run"]
    assert host.state("ordinantia-scanner") == 2
    assert "the runs hold none of ordinantia-scanner" in capsys.readouterr().err


def test_a_statement_that_its_reader_refuses_is_not_written(
    host: Host, capsys: pytest.CaptureFixture[str]
) -> None:
    """The name of a branch says nothing about the commit, so no file appears."""
    statement = host.root / "ordinantia-scanner.json"
    statement.unlink()
    assert host.state("ordinantia-scanner", "main") == 2
    assert "made_by needs a 40-digit commit" in capsys.readouterr().err
    assert not statement.exists()


def test_the_script_is_that_of_the_named_environment(
    host: Host, capsys: pytest.CaptureFixture[str]
) -> None:
    """A start script by its path has to lie in the environment that is measured."""
    runs = host.runs
    scanner = runs["runs"][1]
    script = str(host.root / "scanner" / "bin" / "ordinantia")
    host.write_runs({**runs, "runs": [{**scanner, "argv": [script, *scanner["argv"][1:]]}]})
    assert host.lock("ordinantia-scanner") == 0
    for argv in ([str(host.root / "rigor" / "bin" / "ordinantia"), *scanner["argv"][1:]], []):
        host.write_runs({**runs, "runs": [{**scanner, "argv": argv}]})
        capsys.readouterr()
        (host.root / "ordinantia-scanner.json").unlink(missing_ok=True)
        assert host.state("ordinantia-scanner") == 2
        expected = "a script of another environment" if argv else "is not ordinantia scan-evidence"
        assert expected in capsys.readouterr().err


RUN = {"adapter_id": "rigor-gate", "environment": "/env", "argv": ["rigor"]}


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        (
            {"schema_version": "rigor.standards.tool-runs.v2"},
            "is not rigor.standards.tool-runs.v1",
        ),
        ({"note": ""}, "tool-runs fields do not match"),
        ({"runs": []}, "at least one run"),
        ({"runs": {}}, "at least one run"),
        ({"runs": [RUN, RUN]}, "rigor-gate is unknown or has two runs"),
        ({"runs": [{**RUN, "adapter_id": "other"}]}, "other is unknown or has two runs"),
        ({"runs": [{**RUN, "environment": "env"}]}, "must be an absolute path"),
        ({"runs": [{**RUN, "argv": "rigor"}]}, "run.argv must be a list of texts"),
        ({"runs": [{**RUN, "argv": [1]}]}, "run.argv must be a list of texts"),
        ({"runs": [{**RUN, "cwd": "/"}]}, "run fields do not match"),
    ],
)
def test_a_malformed_document_of_runs_is_refused(changes: dict[str, Any], message: str) -> None:
    """Every run names a known tool, its environment and its command line."""
    document = {"schema_version": "rigor.standards.tool-runs.v1", "runs": [RUN], **changes}
    with pytest.raises(ValueError, match=message):
        parse_tool_runs(json.dumps(document).encode())
