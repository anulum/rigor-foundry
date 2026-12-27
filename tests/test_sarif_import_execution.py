# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — import-profile runs behind the attested write bound, with real tools
"""Verify the bounded import-profile run with real Semgrep, and that the 3 profiles stay unchanged."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository
from syscall_stop import StopRule, run_inspected
from test_adapter_profiles import _write_osv_database

from rigor_foundry.adapter_profiles import profile_by_name
from rigor_foundry.adapter_runtime import SANDBOX_TOOL
from rigor_foundry.audit_primitives import canonical_digest
from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.policy_models import AdapterSpec
from rigor_foundry.sandbox_provenance import inspect_bubblewrap
from rigor_foundry.sarif_import import import_executed_sarif
from rigor_foundry.sarif_import_binding import verify_executed_binding
from rigor_foundry.sarif_import_channel import SecondOutputChannel
from rigor_foundry.sarif_import_document import MAX_SARIF_BYTES, SarifImportRefused
from rigor_foundry.sarif_import_execution import (
    CAP_METHOD,
    FILE_SIZE_CAP,
    LAUNCH_VECTOR_VERSION,
    SecondOutputRun,
    run_import_profile,
)
from rigor_foundry.sarif_import_profile import import_profile_by_name

PROFILE = import_profile_by_name("semgrep-local-sarif-import-v1")
RULES = (
    "rules:\n"
    "  - id: rigor-fixture-eval\n"
    "    languages: [python]\n"
    "    severity: ERROR\n"
    "    message: Dynamic evaluation of an expression argument.\n"
    "    pattern: eval($X)\n"
)
# Bubblewrap opens /proc only while it builds the sandbox, after its own exec and before the
# tool runs; its version and help probes exit before that, so this holds the real launch.
SANDBOX_SETUP = StopRule("openat", Path("/proc"))
# The sandboxed tool opens its configuration only after the sandbox started it, so this
# holds the tool itself, inside the sandbox, with the limits it really runs under.
TOOL_CONFIGURATION = StopRule("openat", Path("/workspace/security/semgrep.yml"))
# A descriptor named in an argument vector by path.
FD_REFERENCE = re.compile(r"/(?:proc/self/fd|dev/fd)/(\d+)")
# Runs one built-in profile adapter and prints whether it completed and its command digest.
RUN_PROFILE = """
import sys
from pathlib import Path

from rigor_foundry import adapters
from rigor_foundry.policy_models import AdapterSpec

spec = AdapterSpec.from_dict(
    {
        "name": sys.argv[2],
        "profile": sys.argv[3],
        "configuration_path": sys.argv[4],
        "target_paths": [sys.argv[5]],
        "timeout_seconds": HANG_GUARD_SECONDS,
        "scope": "full",
        "working_directory": ".",
        "required": True,
    },
    0,
)
result = adapters.run_adapter(Path(sys.argv[1]), spec, trusted=True)
print(result.complete, result.command_digest)
""".replace("HANG_GUARD_SECONDS", str(HANG_GUARD_SECONDS))
# Runs the Semgrep import profile on the checkout's current content and prints its status,
# after printing the target of an inheritable pipe it holds open through the run.
RUN_IMPORT = """
import os
import sys
from pathlib import Path

from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.sarif_import_execution import run_import_profile
from rigor_foundry.sarif_import_profile import import_profile_by_name

root = Path(sys.argv[1])
stray, _ = os.pipe()
os.set_inheritable(stray, True)
print(os.readlink(f"/proc/self/fd/{stray}"), flush=True)
run = run_import_profile(
    root,
    import_profile_by_name("semgrep-local-sarif-import-v1"),
    configuration_path="security/semgrep.yml",
    target_paths=("src",),
    timeout_seconds=HANG_GUARD_SECONDS,
    expected_tracked_content_digest=load_git_inventory(root).tracked_content_digest,
)
print(run.evidence.status)
""".replace("HANG_GUARD_SECONDS", str(HANG_GUARD_SECONDS))


@dataclasses.dataclass(frozen=True)
class Launch:
    """The held launcher's real argument vector, open descriptors and file-size limit."""

    arguments: tuple[str, ...]
    descriptors: dict[int, str]
    file_size_limit: tuple[str, str]

    @property
    def inherited(self) -> set[int]:
        """Return the descriptors beyond the standard three and the held call's own /proc."""
        return {
            number
            for number, target in self.descriptors.items()
            if number > 2 and target != "/proc"
        }

    @property
    def named(self) -> set[int]:
        """Return the descriptors the argument vector names, by path or after --ro-bind-fd."""
        named = {int(found) for part in self.arguments for found in FD_REFERENCE.findall(part)}
        return named | {
            int(self.arguments[index + 1])
            for index, part in enumerate(self.arguments[:-1])
            if part == "--ro-bind-fd"
        }


def _launch(pid: int) -> Launch:
    """Read the held process's argument vector, descriptors and file-size limit from /proc."""
    process = Path(f"/proc/{pid}")
    arguments = tuple(
        os.fsdecode(part) for part in (process / "cmdline").read_bytes().split(b"\0")[:-1]
    )
    descriptors = {
        int(name): os.readlink(process / "fd" / name) for name in os.listdir(process / "fd")
    }
    line = next(
        entry
        for entry in (process / "limits").read_text(encoding="utf-8").splitlines()
        if entry.startswith("Max file size")
    )
    soft, hard = line.split()[3:5]
    return Launch(arguments, descriptors, (soft, hard))


def _held_tool(pid: int) -> tuple[Launch, tuple[str, ...]]:
    """Read the held tool's launch, and the argument vector of the sandbox that started it."""
    status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    parent = next(line.split()[1] for line in status.splitlines() if line.startswith("PPid:"))
    sandbox = Path(f"/proc/{parent}/cmdline").read_bytes().split(b"\0")[:-1]
    return _launch(pid), tuple(os.fsdecode(part) for part in sandbox)


def _spec(name: str, profile: str, configuration: str, target: str) -> AdapterSpec:
    """Return one parsed built-in profile declaration."""
    return AdapterSpec.from_dict(
        {
            "name": name,
            "profile": profile,
            "configuration_path": configuration,
            "target_paths": [target],
            "timeout_seconds": HANG_GUARD_SECONDS,
            "scope": "full",
            "working_directory": ".",
            "required": True,
        },
        0,
    )


def _semgrep_repository(root: Path) -> GitRepository:
    """Commit a repository with one Semgrep rule and one finding."""
    repository = GitRepository.create(root)
    repository.write_text("security/semgrep.yml", RULES)
    repository.write_text("src/app/core.py", "VALUE = 1\n")
    repository.write_text(
        "src/app/settings.py", "def run(expression):\n    return eval(expression)\n"
    )
    repository.commit()
    return repository


def _digest(repository: GitRepository) -> str:
    """Return the tracked content digest of the checkout as it is now."""
    return load_git_inventory(repository.root).tracked_content_digest


def test_the_three_built_in_profiles_keep_their_exact_launch(tmp_path: Path) -> None:
    """Without a second output, Semgrep, Trivy and OSV launch exactly as before the hook.

    Each adapter runs in a child under strace, held when Bubblewrap opens /proc to build
    the sandbox; the held launcher's real argument vector and open descriptors are read
    from /proc.

    Parameters
    ----------
    tmp_path : Path
        Owned repository allocations.
    """
    semgrep = _semgrep_repository(tmp_path / "semgrep")
    trivy = GitRepository.create(tmp_path / "trivy")
    trivy.write_text("security/trivy.yaml", "format: json\n")
    trivy.write_text("infra/Dockerfile", "FROM alpine:3.20\nUSER root\n")
    trivy.commit()
    osv = GitRepository.create(tmp_path / "osv")
    osv.write_text("requirements.txt", "urllib3==1.26.0\n")
    _write_osv_database(osv, tmp_path / "osv-cache", "different-package")
    osv.commit()
    environment = {
        **os.environ,
        "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(tmp_path / "osv-cache"),
    }
    for repository, spec in (
        (semgrep, _spec("semgrep", "semgrep-local-json-v1", "security/semgrep.yml", "src")),
        (trivy, _spec("trivy", "trivy-repository-json-v1", "security/trivy.yaml", "infra")),
        (
            osv,
            _spec(
                "osv",
                "osv-lockfile-offline-json-v1",
                "security/osv-database.json",
                "requirements.txt",
            ),
        ),
    ):
        assert spec.profile is not None and spec.configuration_path is not None
        completed, launch = run_inspected(
            [
                sys.executable,
                "-c",
                RUN_PROFILE,
                str(repository.root),
                spec.name,
                spec.profile,
                spec.configuration_path,
                spec.target_paths[0],
            ],
            SANDBOX_SETUP,
            _launch,
            timeout=HANG_GUARD_SECONDS,
            environment=environment,
        )
        assert completed.returncode == 0, completed.stderr
        complete, command_digest = completed.stdout.splitlines()[-1].split()
        assert complete == "True", spec.name
        expected = profile_by_name(spec.profile).command_arguments(
            f"/workspace/{spec.configuration_path}",
            tuple(f"/workspace/{target}" for target in spec.target_paths),
        )
        assert launch.arguments[-len(expected) - 2 :] == ("--", SANDBOX_TOOL, *expected)
        assert re.fullmatch(r"/proc/[1-9][0-9]*/fd/[0-9]+", launch.arguments[0])
        assert launch.descriptors[0] == "/dev/null"
        assert not any(
            part.startswith(("--fsize", "--sarif-output", "--info-fd", "--block-fd"))
            for part in launch.arguments
        )
        assert launch.inherited == launch.named and len(launch.inherited) == 1
        executable = profile_by_name(spec.profile).executable
        assert command_digest == canonical_digest((executable, *expected))


def test_a_real_semgrep_run_writes_sarif_that_imports_as_executed(tmp_path: Path) -> None:
    """The bounded run's second output binds to its JSON and imports as executed.

    The launch is checked in a child under strace, held when the sandboxed tool opens its
    configuration: the tool's real argument vector, its file-size limit and its exact
    descriptor set, and the argument vector of the Bubblewrap that started it. The child
    holds an inheritable pipe of its own through the run, which must not reach the tool.
    The run whose records are checked then happens in this process.

    Parameters
    ----------
    tmp_path : Path
        Owned repository allocation.
    """
    repository = _semgrep_repository(tmp_path / "repository")
    completed, (tool, sandbox) = run_inspected(
        [sys.executable, "-c", RUN_IMPORT, str(repository.root)],
        TOOL_CONFIGURATION,
        _held_tool,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 0, completed.stderr
    *_, stray, status = completed.stdout.splitlines()
    assert status == "findings" and stray.startswith("pipe:[")
    assert tool.file_size_limit == (str(FILE_SIZE_CAP), str(FILE_SIZE_CAP))
    assert tool.arguments[-2] == "src"
    channel = int(tool.arguments[-1].removeprefix("--sarif-output=/dev/fd/"))
    assert tool.descriptors[channel].startswith("/memfd:rigor-second-output")
    # Exactly: stdin from /dev/null, the two output pipes, the channel, and what the tool
    # opened itself by then: /dev/null and its configuration. Neither Bubblewrap's
    # executable nor its info and block pipe ends nor the child's stray pipe is there.
    assert tool.descriptors[0] == "/dev/null"
    assert all(tool.descriptors[number].startswith("pipe:[") for number in (1, 2))
    assert sorted(
        target for number, target in tool.descriptors.items() if number not in (0, 1, 2, channel)
    ) == ["/dev/null", "/workspace/security/semgrep.yml"]
    assert stray not in tool.descriptors.values()
    assert re.fullmatch(r"/proc/[1-9][0-9]*/fd/[0-9]+", sandbox[0])
    assert (sandbox[1], sandbox[3]) == ("--info-fd", "--block-fd")
    assert not any(part.startswith("--fsize") for part in sandbox)
    run = run_import_profile(
        repository.root,
        PROFILE,
        configuration_path="security/semgrep.yml",
        target_paths=("src",),
        timeout_seconds=HANG_GUARD_SECONDS,
        expected_tracked_content_digest=_digest(repository),
    )
    assert (
        run.evidence.status == "findings" and run.launch_vector["version"] == LAUNCH_VECTOR_VERSION
    )
    inventory = load_git_inventory(repository.root)
    assert run.tracked_content_digest == inventory.tracked_content_digest
    report, binding = import_executed_sarif(run, inventory=inventory, head=inventory.head)
    (candidate,) = report.imported_candidates
    assert (candidate.anchor.path, candidate.anchor.line_start) == ("src/app/settings.py", 2)
    assert (
        report.provenance == "executed"
        and report.profile_evidence_digest == binding.binding_digest
    )
    record = verify_executed_binding(json.loads(binding.to_json()))
    assert record["consistent_findings"] == 1 and record["launch_vector"] == run.launch_vector
    assert record["launch_vector"] == {
        "version": LAUNCH_VECTOR_VERSION,
        "sandbox_identity": inspect_bubblewrap().identity_digest,
        "file_size_cap": FILE_SIZE_CAP,
        "cap_method": CAP_METHOD,
    }
    assert record["tracked_content_digest"] == inventory.tracked_content_digest


# Set by CI's test job: the full-size run writes more than 32 MiB through Semgrep.
FULL_SIZE_FLAG = "RIGOR_REQUIRE_FULL_SIZE_SARIF"


def _full_size_rules(count: int, message_length: int) -> str:
    """Return Semgrep rules that match nothing but carry long messages.

    Semgrep's SARIF lists every rule with its message, while its JSON lists only
    findings, so the second output grows past the cap while the first stays small.
    """
    rules = "".join(
        f"  - id: rigor-full-size-{index:05d}\n"
        "    languages: [python]\n"
        "    severity: ERROR\n"
        f"    message: {'m' * message_length}\n"
        f"    pattern: rigor_never_called_{index}($X)\n"
        for index in range(count)
    )
    return f"rules:\n{rules}"


def test_a_cap_below_the_output_size_fails_the_run_instead_of_cutting_it(tmp_path: Path) -> None:
    """A second output past the real file-size cap fails the tool's write, so nothing is bound.

    The rules make Semgrep's SARIF larger than the cap the launcher sets. The same
    scan, run here without the launcher, writes a SARIF file larger than
    FILE_SIZE_CAP; under the attested launcher the write past the cap fails and the
    run is incomplete. The run takes tens of seconds, so it runs where the
    environment requires it, as CI's test job does.

    Parameters
    ----------
    tmp_path : Path
        Owned repository allocation.
    """
    if os.environ.get(FULL_SIZE_FLAG) != "1":
        pytest.skip(f"the full-size SARIF run is required where {FULL_SIZE_FLAG}=1")
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("security/semgrep.yml", _full_size_rules(700, 20_000))
    repository.write_text("src/app/core.py", "VALUE = 1\n")
    repository.commit()
    semgrep = shutil.which("semgrep")
    assert semgrep is not None
    uncapped = tmp_path / "uncapped.sarif"
    measured = subprocess.run(
        [
            semgrep,
            "scan",
            "--config",
            "security/semgrep.yml",
            "--metrics",
            "off",
            "--disable-version-check",
            "--json",
            f"--sarif-output={uncapped}",
            "src",
        ],
        cwd=repository.root,
        capture_output=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert measured.returncode == 0, measured.stderr[-2000:]
    assert uncapped.stat().st_size > FILE_SIZE_CAP
    assert len(measured.stdout) < 1024 * 1024
    with pytest.raises(SarifImportRefused) as refused:
        run_import_profile(
            repository.root,
            PROFILE,
            configuration_path="security/semgrep.yml",
            target_paths=("src",),
            timeout_seconds=HANG_GUARD_SECONDS,
            expected_tracked_content_digest=_digest(repository),
        )
    assert refused.value.reason == "incomplete-evidence"


def test_an_incomplete_run_never_reads_its_second_output(tmp_path: Path) -> None:
    """A run whose configuration is invalid is partial, so the channel is closed unread.

    Parameters
    ----------
    tmp_path : Path
        Owned repository allocation.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("security/semgrep.yml", "rules: [not, a, rule]\n")
    repository.write_text("src/app/core.py", "VALUE = 1\n")
    repository.commit()
    with pytest.raises(SarifImportRefused) as refused:
        run_import_profile(
            repository.root,
            PROFILE,
            configuration_path="security/semgrep.yml",
            target_paths=("src",),
            timeout_seconds=HANG_GUARD_SECONDS,
            expected_tracked_content_digest=_digest(repository),
        )
    assert refused.value.reason == "incomplete-evidence"


def test_the_wrapped_launch_reports_its_child_and_waits_for_the_bound() -> None:
    """Bubblewrap gets its info and block descriptors, and the channel is passed on."""
    assert FILE_SIZE_CAP == MAX_SARIF_BYTES + 1
    with SecondOutputChannel() as channel:
        run = SecondOutputRun(PROFILE, channel)
        launch, descriptors = run.wrap(("--unshare-all",), (9, 10), "4" * 64)
        try:
            info, block = int(launch[1]), int(launch[3])
            assert launch == (
                "--info-fd",
                str(info),
                "--block-fd",
                str(block),
                "--unshare-all",
            )
            assert descriptors == (9, 10, info, block, channel.descriptor)
            assert run.sandbox_identity == "4" * 64
            assert (
                run.command_arguments("/workspace/r.yaml", ("src",))[-1]
                == f"--sarif-output={channel.path}"
            )
        finally:
            run.close()
        run.close()


def test_a_checkout_that_moves_between_inventory_and_run_is_refused(tmp_path: Path) -> None:
    """The run accepts only the tracked content the SARIF will be anchored against.

    Parameters
    ----------
    tmp_path : Path
        Owned repository allocation.
    """
    repository = _semgrep_repository(tmp_path / "repository")
    expected = _digest(repository)
    repository.write_text("src/app/core.py", "VALUE = 2\n")
    repository.commit()
    with pytest.raises(RuntimeError, match="does not match the audited tracked input"):
        run_import_profile(
            repository.root,
            PROFILE,
            configuration_path="security/semgrep.yml",
            target_paths=("src",),
            timeout_seconds=HANG_GUARD_SECONDS,
            expected_tracked_content_digest=expected,
        )
    moved = _digest(repository)
    run = run_import_profile(
        repository.root,
        PROFILE,
        configuration_path="security/semgrep.yml",
        target_paths=("src",),
        timeout_seconds=HANG_GUARD_SECONDS,
        expected_tracked_content_digest=moved,
    )
    assert run.tracked_content_digest == moved != expected
