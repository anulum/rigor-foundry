# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the coordination resolver of a project registry
"""Compute, install, replace and restore the file that names the record folders."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest
from hang_guard import HANG_GUARD_SECONDS
from test_project_memory_activation_plan import proposal
from test_project_registry_cutover import REGISTRY_PATH, filesystem
from test_project_registry_models import consumers, group, profiled_registry, project, registry
from test_project_registry_recovery import run_crash_worker

from rigor_foundry.project_record_survey import (
    RecordFoldersInvalid,
    RecordFolderSurvey,
    survey_record_folders,
)
from rigor_foundry.project_registry_cutover import (
    ProjectRegistryConsumerUpdate,
    ProjectRegistryCutoverInvalid,
    ProjectRegistryCutoverPlan,
    apply_project_registry_cutover,
    load_project_registry_state,
)
from rigor_foundry.project_registry_models import (
    PROJECT_REGISTRY_MAX_CONSUMER_BYTES,
    PROJECT_REGISTRY_MAX_PROJECTS,
    ProjectRegistration,
    ProjectRegistry,
    ProjectRegistryConsumer,
    ProjectRegistryInvalid,
)
from rigor_foundry.project_registry_recovery import recover_project_registry_cutover
from rigor_foundry.project_registry_views import (
    ProjectRegistryConsumerOutput,
    build_coordination_resolver_output,
    build_registry_consumer_outputs,
    validate_consumer_output_for_registry,
)
from tools.project_registry_cutover import main

# The file stands beside the registry that the cutover tests write.
RESOLVER_PATH = f"{PurePosixPath(REGISTRY_PATH).parent}/coordination_resolver.json"
RESOLVER = ProjectRegistryConsumer(
    "coordination-resolver", "coordination-resolver", RESOLVER_PATH, None, None
)
LATER = "2026-09-04T12:01:00.000000Z"
COORDINATION = ".coordination"
AREAS = ("session_logs", "session_handovers")
EARLIER: dict[str, object] = {
    "schema_version": "gotm-project-coordination-resolver.v1",
    "projects": [{"project_id": "PROJECT-A", "sessions_path": "sessions/PROJECT-A"}],
}
OTHER: dict[str, object] = {
    "schema_version": "gotm-project-coordination-resolver.v3",
    "projects": [],
}

Outputs = tuple[ProjectRegistryConsumerOutput, ...]


def _with_resolver(base: ProjectRegistry, resolver: ProjectRegistryConsumer) -> ProjectRegistry:
    """Return the registry with one more consumer.

    Parameters
    ----------
    base : ProjectRegistry
        The registry.
    resolver : ProjectRegistryConsumer
        The coordination resolver.

    Returns
    -------
    ProjectRegistry
        A registry of the same time, with its own digest.
    """
    return ProjectRegistry.build(
        generated_at=base.generated_at,
        previous_registry_sha256=base.previous_registry_sha256,
        authority=base.authority,
        groups=base.groups,
        projects=base.projects,
        consumers=tuple(sorted((*base.consumers, resolver), key=lambda item: item.consumer_id)),
    )


def _registry(previous: ProjectRegistry | None = None) -> ProjectRegistry:
    """Return a registry of two projects, or its successor.

    Parameters
    ----------
    previous : ProjectRegistry | None, default=None
        The registry that the new one follows.

    Returns
    -------
    ProjectRegistry
        The registry; its first project is in GROUP-A, its second in GROUP-B.
    """
    base = registry(
        groups=(group("GROUP-A"), group("GROUP-B")),
        projects=(project("PROJECT-A", "GROUP-A"), project("PROJECT-B", "GROUP-B")),
    )
    if previous is not None:
        base = replace(base, generated_at=LATER, previous_registry_sha256=previous.registry_sha256)
    return _with_resolver(base, RESOLVER)


def _outputs(source: ProjectRegistry, payload: dict[str, object] | None = None) -> Outputs:
    """Return every output of a registry.

    Parameters
    ----------
    source : ProjectRegistry
        The registry.
    payload : dict[str, object] | None, default=None
        Another payload of the resolver.

    Returns
    -------
    Outputs
        The outputs, in the order of the consumers.
    """
    return tuple(
        ProjectRegistryConsumerOutput.build(source, RESOLVER, payload)
        if payload is not None and output.consumer_kind == "coordination-resolver"
        else output
        for output in build_registry_consumer_outputs(source, {})
    )


def _plan(
    candidate: ProjectRegistry, outputs: Outputs, installed: Outputs = ()
) -> ProjectRegistryCutoverPlan:
    """Return the plan that replaces the installed outputs.

    Parameters
    ----------
    candidate : ProjectRegistry
        The registry to install.
    outputs : Outputs
        Its outputs.
    installed : Outputs, default=()
        What is in place.

    Returns
    -------
    ProjectRegistryCutoverPlan
        The plan.
    """
    digests = {output.consumer_id: output.output_sha256 for output in installed}
    return ProjectRegistryCutoverPlan.build(
        candidate,
        expected_registry_sha256=candidate.previous_registry_sha256,
        updates=tuple(
            ProjectRegistryConsumerUpdate.build(
                output, expected_sha256=digests.get(output.consumer_id)
            )
            for output in outputs
        ),
    )


def _deployment(tmp_path: Path, source: ProjectRegistry) -> tuple[Path, Path]:
    """Create the folders of a deployment, with the record folders of its groups.

    Parameters
    ----------
    tmp_path : Path
        The folder that receives it.
    source : ProjectRegistry
        The registry that names the groups.

    Returns
    -------
    tuple[Path, Path]
        The root and the folder of the transactions.
    """
    root, transactions = filesystem(tmp_path, source)
    for area in AREAS:
        for item in source.groups:
            (root / COORDINATION / area / item.group_id).mkdir(parents=True)
    return root, transactions


def _install(root: Path, source: ProjectRegistry, outputs: Outputs) -> None:
    """Write a registry and its outputs as an earlier version left them.

    Parameters
    ----------
    root : Path
        The root of the deployment.
    source : ProjectRegistry
        The registry.
    outputs : Outputs
        Its outputs.
    """
    files = {output.target_path: output.to_bytes() for output in outputs}
    for path, payload in {REGISTRY_PATH: source.to_bytes(), **files}.items():
        (root / path).write_bytes(payload)
        (root / path).chmod(0o600)


def test_the_resolver_names_both_folders_of_every_project() -> None:
    """The payload follows from the registry; a caller can neither supply nor change it."""
    source = _registry()
    output = build_coordination_resolver_output(source, RESOLVER)
    assert output.payload == {
        "schema_version": "gotm-project-coordination-resolver.v2",
        "projects": [
            {
                "project_id": f"PROJECT-{letter}",
                "owning_group_id": f"GROUP-{letter}",
                "sessions_path": f"{COORDINATION}/session_logs/GROUP-{letter}/PROJECT-{letter}",
                "handovers_path": (
                    f"{COORDINATION}/session_handovers/GROUP-{letter}/PROJECT-{letter}"
                ),
            }
            for letter in "AB"
        ],
    }
    assert output in build_registry_consumer_outputs(source, {})
    assert validate_consumer_output_for_registry(source, output) == RESOLVER
    with pytest.raises(ProjectRegistryInvalid, match="global consumer payloads do not match"):
        build_registry_consumer_outputs(source, {"coordination-resolver": EARLIER})


def test_the_largest_registry_fits_the_limit_of_a_consumer() -> None:
    """Every project of the largest registry with the longest names stays readable."""
    longest = "G" * (128 - len("group-view-"))
    groups = (group(longest),)
    projects = tuple(
        project(f"P{index:0127d}", longest, memory_state="absent")
        for index in range(PROJECT_REGISTRY_MAX_PROJECTS)
    )
    source = _with_resolver(registry(groups=groups, projects=projects), RESOLVER)
    payload = build_coordination_resolver_output(source, RESOLVER).to_bytes()
    assert len(payload) <= PROJECT_REGISTRY_MAX_CONSUMER_BYTES
    parsed = ProjectRegistryConsumerOutput.from_bytes(payload)
    assert validate_consumer_output_for_registry(source, parsed) == RESOLVER


def test_only_an_unprofiled_registry_has_a_resolver() -> None:
    """A deployment profile names its own layers, which this file does not know yet."""
    source = _registry()
    with pytest.raises(ProjectRegistryInvalid, match="is not a coordination resolver"):
        build_coordination_resolver_output(source, source.consumers[1])
    with pytest.raises(ProjectRegistryInvalid, match="has no coordination resolver yet"):
        build_registry_consumer_outputs(profiled_registry(source), {})


def test_a_payload_with_one_other_path_is_refused_everywhere() -> None:
    """A computed file is compared as a whole, also when it is already in place."""
    source = _registry()
    payload = dict(build_coordination_resolver_output(source, RESOLVER).payload)
    projects = [dict(item) for item in _entries(payload)]
    projects[1]["sessions_path"] = f"{COORDINATION}/session_logs/GROUP-A/PROJECT-B"
    changed = ProjectRegistryConsumerOutput.build(
        source, RESOLVER, payload | {"projects": projects}
    )
    for installed in (False, True):
        with pytest.raises(ProjectRegistryInvalid, match="differs from registry"):
            validate_consumer_output_for_registry(source, changed, installed=installed)


def _entries(payload: dict[str, object]) -> list[dict[str, object]]:
    """Return the entries of the projects in a payload.

    Parameters
    ----------
    payload : dict[str, object]
        The payload of a resolver.

    Returns
    -------
    list[dict[str, object]]
        One entry for each project.
    """
    entries = payload["projects"]
    assert isinstance(entries, list)
    return entries


def test_a_cutover_replaces_the_earlier_version(tmp_path: Path) -> None:
    """The file whose payload the caller supplied is read, replaced and not accepted anew."""
    first = _registry()
    root, transactions = _deployment(tmp_path, first)
    installed = _outputs(first, EARLIER)
    _install(root, first, installed)
    assert load_project_registry_state(root, REGISTRY_PATH) == first
    second = _registry(first)
    with pytest.raises(ProjectRegistryCutoverInvalid, match="does not match registry"):
        _plan(second, _outputs(second, EARLIER), installed)
    receipt = apply_project_registry_cutover(
        root, REGISTRY_PATH, transactions, _plan(second, _outputs(second), installed)
    )
    assert receipt.outcome == "committed"
    assert load_project_registry_state(root, REGISTRY_PATH) == second
    in_place = ProjectRegistryConsumerOutput.from_bytes((root / RESOLVER_PATH).read_bytes())
    assert in_place == build_coordination_resolver_output(second, RESOLVER)


def test_a_recovery_restores_the_earlier_version(tmp_path: Path) -> None:
    """An interrupted cutover ends with the exact bytes that were in place before it."""
    first = _registry()
    root, transactions = _deployment(tmp_path, first)
    installed = _outputs(first, EARLIER)
    _install(root, first, installed)
    before = (root / RESOLVER_PATH).read_bytes()
    second = _registry(first)
    run_crash_worker(root, transactions, _plan(second, _outputs(second), installed), 2)
    assert (root / RESOLVER_PATH).read_bytes() != before
    receipt = recover_project_registry_cutover(
        root, REGISTRY_PATH, transactions, second.generation_id, second.registry_sha256
    )
    assert receipt.outcome == "rolled-back"
    assert (root / RESOLVER_PATH).read_bytes() == before
    assert load_project_registry_state(root, REGISTRY_PATH) == first


def test_another_version_in_place_is_refused(tmp_path: Path) -> None:
    """Neither the start of a cutover nor the load of the state accepts it."""
    first = _registry()
    root, transactions = _deployment(tmp_path, first)
    installed = _outputs(first, OTHER)
    _install(root, first, installed)
    with pytest.raises(ProjectRegistryCutoverInvalid, match="registry state is invalid"):
        load_project_registry_state(root, REGISTRY_PATH)
    second = _registry(first)
    with pytest.raises(ProjectRegistryCutoverInvalid, match="current consumer output is invalid"):
        apply_project_registry_cutover(
            root, REGISTRY_PATH, transactions, _plan(second, _outputs(second), installed)
        )
    assert (root / REGISTRY_PATH).read_bytes() == first.to_bytes()


@pytest.mark.parametrize(("side", "payload"), [("prior", OTHER), ("candidate", EARLIER)])
def test_a_recovery_refuses_a_snapshot_with_another_version(
    side: str, payload: dict[str, object], tmp_path: Path
) -> None:
    """The earlier version can be restored; no other one can, and none can be finished.

    Parameters
    ----------
    side : str
        The snapshot that is changed.
    payload : dict[str, object]
        Its resolver payload.
    tmp_path : Path
        The folder of the deployment.
    """
    first = _registry()
    root, transactions = _deployment(tmp_path, first)
    installed = _outputs(first, EARLIER)
    _install(root, first, installed)
    second = _registry(first)
    run_crash_worker(root, transactions, _plan(second, _outputs(second), installed), 2)
    (transaction,) = (path for path in transactions.iterdir() if path.is_dir())
    (snapshot,) = (transaction / side).glob("*_coordination-resolver.json")
    changed = ProjectRegistryConsumerOutput.build(
        first if side == "prior" else second, RESOLVER, payload
    )
    snapshot.write_bytes(changed.to_bytes())
    with pytest.raises(ProjectRegistryCutoverInvalid, match="recovery evidence is invalid"):
        recover_project_registry_cutover(
            root, REGISTRY_PATH, transactions, second.generation_id, second.registry_sha256
        )


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (None, None),
        (EARLIER, "activation changes a global payload"),
        (OTHER, "coordination resolver payload differs from registry"),
    ],
)
def test_an_activation_keeps_the_resolver(
    payload: dict[str, object] | None, message: str | None
) -> None:
    """The earlier version is replaced by its own cutover, not together with a memory.

    Parameters
    ----------
    payload : dict[str, object] | None
        The payload of the resolver that is in place; without it the computed one.
    message : str | None
        The refusal; without it the activation is valid.
    """
    base = proposal()
    selectors = {"global-boot": {"selector": "explicit"}}
    previous = _with_resolver(base.previous, RESOLVER)
    candidate = _with_resolver(
        replace(base.cutover.candidate, previous_registry_sha256=previous.registry_sha256),
        RESOLVER,
    )
    installed = tuple(
        ProjectRegistryConsumerOutput.build(previous, RESOLVER, payload)
        if payload is not None and output.consumer_kind == "coordination-resolver"
        else output
        for output in build_registry_consumer_outputs(previous, selectors)
    )
    base.previous, base.prior_outputs = previous, installed
    base.cutover = _plan(
        candidate, build_registry_consumer_outputs(candidate, selectors), installed
    )
    if message is None:
        assert len(base.check()) == hashlib.sha256().digest_size * 2
    else:
        with pytest.raises(ValueError, match=message):
            base.check()


def test_a_new_group_needs_its_folders_before_its_generation(tmp_path: Path) -> None:
    """The folders are compared with the registry to install, not with the one in place."""
    first = _registry()
    root, transactions = _deployment(tmp_path, first)
    installed = _outputs(first)
    _install(root, first, installed)
    groups = (*first.groups, group("GROUP-C"))
    base = registry(
        groups=groups,
        projects=first.projects,
        generated_at=LATER,
        previous=first.registry_sha256,
    )
    second = _with_resolver(base, RESOLVER)
    (root / groups[-1].root_path / "agentic_group_memory").mkdir(parents=True)
    plan = _plan(second, _outputs(second), installed)
    with pytest.raises(ProjectRegistryCutoverInvalid, match="record folder session_logs/GROUP-C"):
        apply_project_registry_cutover(root, REGISTRY_PATH, transactions, plan)
    for area in AREAS:
        (root / COORDINATION / area / "GROUP-C").mkdir()
    receipt = apply_project_registry_cutover(root, REGISTRY_PATH, transactions, plan)
    assert receipt.outcome == "committed"


@pytest.mark.parametrize("broken", ["missing", "link", "file"])
@pytest.mark.parametrize("folder", [*AREAS, *(f"{area}/GROUP-B" for area in AREAS)])
def test_a_cutover_needs_the_folder_of_every_area_and_group(
    folder: str, broken: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Another layout stops the cutover before the first write, and no folder is created.

    Parameters
    ----------
    folder : str
        The folder that is not as it has to be.
    broken : str
        What is in its place.
    tmp_path : Path
        The folder of the deployment.
    capsys : pytest.CaptureFixture[str]
        What the command prints.
    """
    source = _registry()
    root, transactions = _deployment(tmp_path, source)
    path = root / COORDINATION / folder
    if broken == "link":
        shutil.move(path, tmp_path / "elsewhere")
        path.symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    else:
        shutil.rmtree(path)
    if broken == "file":
        path.write_bytes(b"")
    message = f"the record folder {folder} is missing, is a link or cannot be read"
    with pytest.raises(ProjectRegistryCutoverInvalid, match=f"^{message}$"):
        apply_project_registry_cutover(
            root, REGISTRY_PATH, transactions, _plan(source, _outputs(source))
        )
    assert not (root / REGISTRY_PATH).exists()
    assert [item.name for item in transactions.iterdir()] == [".cutover.lock"]
    assert path.exists() == (broken != "missing")
    assert main(_arguments(tmp_path, root, transactions, source)) == 1
    assert capsys.readouterr().out == f"project-registry-cutover: FAIL: {message}\n"


def _arguments(
    tmp_path: Path, root: Path, transactions: Path, source: ProjectRegistry
) -> list[str]:
    """Write a complete first generation and return the arguments of the command.

    Parameters
    ----------
    tmp_path : Path
        The folder that receives the files.
    root : Path
        The root of the deployment.
    transactions : Path
        The folder of the transactions.
    source : ProjectRegistry
        The registry to install.

    Returns
    -------
    list[str]
        The arguments without ``--apply``.
    """
    candidate = tmp_path / "registry.json"
    candidate.write_bytes(source.to_bytes())
    arguments = [str(root), REGISTRY_PATH, str(candidate), str(transactions)]
    arguments += ["--expected-current", "ABSENT"]
    for output in _outputs(source):
        path = tmp_path / f"{output.consumer_id}.json"
        path.write_bytes(output.to_bytes())
        arguments += ["--consumer-output", str(path)]
        arguments += ["--expected-consumer", f"{output.consumer_id}=ABSENT"]
    return arguments


def test_the_command_lists_what_only_one_side_has(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A project without records and records without a project are named, not refused."""
    source = _registry()
    root, transactions = _deployment(tmp_path, source)
    logs, handovers = (root / COORDINATION / area for area in AREAS)
    (logs / "GROUP-A/PROJECT-A").mkdir()
    (handovers / "GROUP-A/PROJECT-A").mkdir()
    (handovers / "GROUP-B/PROJECT_B").mkdir()
    (handovers / "GROUP-B/PROJECT-B").symlink_to("PROJECT_B", target_is_directory=True)
    (logs / "GROUP_A\n").mkdir()
    (logs / "OTHER").symlink_to("GROUP-A", target_is_directory=True)
    (logs / "README.md").write_bytes(b"")
    arguments = _arguments(tmp_path, root, transactions, source)
    listed = (
        'no record folder yet: "session_handovers/GROUP-B/PROJECT-B"\n'
        'no record folder yet: "session_logs/GROUP-B/PROJECT-B"\n'
        "record folder of no registered group or project: "
        '"session_handovers/GROUP-B/PROJECT_B"\n'
        'record folder of no registered group or project: "session_logs/GROUP_A\\n"\n'
        'record folder of no registered group or project: "session_logs/OTHER"\n'
    )
    assert main(arguments) == 0
    assert capsys.readouterr().out == f"project-registry-cutover: VALID\n{listed}"
    assert not (root / REGISTRY_PATH).exists()
    applied = subprocess.run(
        [sys.executable, "-m", "tools.project_registry_cutover", *arguments, "--apply"],
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert (applied.returncode, applied.stderr) == (0, "")
    assert applied.stdout == f"project-registry-cutover: COMMITTED\n{listed}"
    assert not (logs / "GROUP-B/PROJECT-B").exists()


def test_projects_without_a_group_need_no_group_folder(tmp_path: Path) -> None:
    """The reserved group is not registered; its folder counts when it exists."""
    value = project("PROJECT-C", "GROUP-A", memory_state="absent").to_dict()
    value |= {"owning_group_id": "UNASSIGNED", "canonical_path": "09_OTHER/PROJECT-C"}
    loose = ProjectRegistration.from_dict(value, "project")
    projects = (project("PROJECT-A", "GROUP-A"), loose)
    source = _with_resolver(registry(projects=projects), RESOLVER)
    root, _ = _deployment(tmp_path, source)
    absent = [
        f"{area}/{tail}"
        for area in AREAS
        for tail in ("GROUP-A/PROJECT-A", "UNASSIGNED/PROJECT-C")
    ]
    assert survey_record_folders(root, source) == RecordFolderSurvey(tuple(sorted(absent)))
    (root / COORDINATION / "session_logs/UNASSIGNED/PROJECT-C").mkdir(parents=True)
    absent.remove("session_logs/UNASSIGNED/PROJECT-C")
    assert survey_record_folders(root, source) == RecordFolderSurvey(tuple(sorted(absent)))


def test_a_registry_without_a_resolver_names_no_record_folder(tmp_path: Path) -> None:
    """Such a deployment need not have the layout, so nothing is read."""
    source = registry()
    assert source.consumers == consumers(source.projects, source.groups)
    assert survey_record_folders(tmp_path, source) == RecordFolderSurvey()
    with pytest.raises(RecordFoldersInvalid, match=r"^the record folder session_logs is missing"):
        survey_record_folders(tmp_path, _registry())
