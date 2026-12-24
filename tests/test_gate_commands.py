# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the command lines of gate tools
"""Read command lines of the gate tools, and hold the option table to the real parser."""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from rigor_foundry.audit_primitives import AUDIT_DOMAINS
from rigor_foundry.gate_commands import GATE_TOOLS, CommandRefused, GateCall, GateTool
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.stable_contract import PROVISIONAL_CLI_COMMANDS

RIGOR = GATE_TOOLS["rigor-gate"]
SCANNER = GATE_TOOLS["ordinantia-scanner"]


def test_a_command_is_written_without_what_changes(tmp_path: Path) -> None:
    """Paths, digests and the commit are named by kind, and the rules by content."""
    rules = {}
    for name in ("one", "two", "registry"):
        (tmp_path / name).write_text(name, encoding="utf-8")
        rules[name] = hashlib.sha256(name.encode()).hexdigest()
    call = RIGOR.read(
        (
            "/env/bin/rigor",
            "standards-audit",
            "--revision",
            "a" * 40,
            "--registry",
            str(tmp_path / "registry"),
            f"--pack={tmp_path / 'two'}",
            "--dry-run",
            "--pack",
            str(tmp_path / "one"),
            "--registry-sha256",
            "b" * 64,
            "--kind",
            "member",
            "--repository",
            "/checkout",
        )
    )
    assert " ".join(call.argv) == (
        "rigor standards-audit --dry-run --kind member --pack {path} --registry {path} "
        "--registry-sha256 {digest} --repository {path} --revision {revision}"
    )
    packs = sorted([rules["one"], rules["two"]])
    assert call.rules == (
        ("pack", packs[0]),
        ("pack", packs[1]),
        ("registry", rules["registry"]),
    )
    assert call.given[:2] == (("--revision", "a" * 40), ("--registry", str(tmp_path / "registry")))


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (("rigor",), "not rigor standards-audit"),
        (("rigor", "tier0-audit"), "not rigor standards-audit"),
        (("other", "standards-audit"), "not rigor standards-audit"),
        (("rigor", "standards-audit", "--reg", "x"), "--reg is not an option with a known"),
        (("rigor", "standards-audit", "registry.json"), "registry.json is not an option"),
        (("rigor", "standards-audit", "--dry-run=yes"), "--dry-run takes no value"),
        (("rigor", "standards-audit", "--name"), "--name has no value"),
        (("rigor", "standards-audit", "--name", "--dry-run"), "--name has no value"),
    ],
)
def test_another_or_unclear_command_is_refused(argv: tuple[str, ...], message: str) -> None:
    """What the table does not know could change the result, so it is refused."""
    with pytest.raises(CommandRefused, match=message):
        RIGOR.read(argv)


def test_a_rule_file_may_have_64_mebibytes(tmp_path: Path) -> None:
    """The largest file is read whole, and one more byte is refused."""
    rules = tmp_path / "pack"
    with rules.open("wb") as output:
        output.truncate(64 * 1024 * 1024)
    argv = ("rigor", "standards-audit", "--pack", str(rules))
    digest = hashlib.sha256(bytes(64 * 1024 * 1024)).hexdigest()
    assert RIGOR.read(argv).rules == (("pack", digest),)
    with rules.open("r+b") as output:
        output.truncate(64 * 1024 * 1024 + 1)
    with pytest.raises(ValueError, match="67108864"):
        RIGOR.read(argv)


def test_a_call_and_a_tool_cannot_be_changed() -> None:
    """The command that was checked is the one that is recorded."""
    records: tuple[tuple[GateCall | GateTool, str], ...] = (
        (RIGOR.read(("rigor", "standards-audit")), "argv"),
        (RIGOR, "options"),
    )
    for record, field in records:
        with pytest.raises(FrozenInstanceError):
            setattr(record, field, None)


def test_every_option_of_the_audit_has_a_role() -> None:
    """A new option of the command needs a decision about its role."""
    assert set(RIGOR.options) == set(PROVISIONAL_CLI_COMMANDS["standards-audit"].options)


def test_only_a_file_with_rules_is_recorded_by_its_content(tmp_path: Path) -> None:
    """The locks that a run is held to are no rules of it, and a name stays readable."""
    locks = tmp_path / "locks"
    locks.write_text("{}", encoding="utf-8")
    argv = ("rigor", "standards-audit", "--adapter-locks", str(locks), "--name", "Demo")
    call = RIGOR.read(argv)
    assert " ".join(call.argv) == "rigor standards-audit --adapter-locks {path} --name Demo"
    assert call.rules == ()


@pytest.mark.parametrize("tool", [RIGOR, SCANNER], ids=["audit", "scanner"])
def test_a_tool_answers_for_every_domain_but_module_size(tool: GateTool) -> None:
    """No control about module size asks for either tool."""
    assert set(AUDIT_DOMAINS) - set(tool.domains) == {"godfile-responsibility"}
    assert list(tool.domains) == sorted(tool.domains)


def test_the_scanner_has_no_rules_and_starts_nothing() -> None:
    """All its rules are in its package, and it reads the repository itself."""
    call = SCANNER.read(("ordinantia", "scan-evidence", "--root", "/checkout", "--json"))
    assert call.argv == ("ordinantia", "scan-evidence", "--json", "--root", "{path}")
    assert call.rules == ()
    assert SCANNER.programs(call) == {}


def _programs(*options: str) -> dict[str, Path]:
    """Return the programs of an audit with these options."""
    return RIGOR.programs(RIGOR.read(("rigor", "standards-audit", *options)))


def test_the_audit_names_the_programs_that_it_would_start(tmp_path: Path) -> None:
    """Git is found by the audit's own trust rule, with signers their program too."""
    runner = GitRunner()
    git = Path(runner.provenance.resolved_path)
    assert _programs() == {"git": git}
    signers = tmp_path / "signers"
    signers.write_text("", encoding="utf-8")
    keygen = runner.trusted_program("ssh-keygen")
    assert keygen is not None
    assert _programs("--allowed-signers", str(signers)) == {"git": git, "ssh-keygen": keygen}


def test_the_limits_of_the_command_line_decide(tmp_path: Path) -> None:
    """The run's own trust roots and version limits are used, not the defaults."""
    git = Path(GitRunner().provenance.resolved_path)
    folder = tmp_path / "trusted"
    folder.mkdir(mode=0o755)
    copied = Path(shutil.copy2(git, folder / "git"))
    named = ("--git-executable", str(copied), "--git-trust-root", str(folder))
    assert _programs(*named) == {"git": copied}
    signers = tmp_path / "signers"
    signers.write_text("", encoding="utf-8")
    with pytest.raises(CommandRefused, match="no trusted ssh-keygen exists"):
        _programs(*named, "--allowed-signers", str(signers))
    with pytest.raises(RuntimeError, match="version"):
        _programs(*named, "--git-min-version", "98.0.0", "--git-max-version-exclusive", "99.0.0")
