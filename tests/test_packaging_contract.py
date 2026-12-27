# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Reproducible packaging contract tests
"""Verify release inputs and resource-bounded preflight composition."""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path

import pytest
from distribution_support import copy_build_inputs
from hang_guard import HANG_GUARD_SECONDS
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from rigor_foundry.version import __version__
from tools._repository import ROOT
from tools.check_image_referrers import KINDS
from tools.ci_workflows import ci_jobs, read_workflow


def test_private_memory_has_portable_repository_exclusions() -> None:
    """Clones and local Docker contexts retain the private-memory boundary."""
    assert "/agentic_project_memory/" in (ROOT / ".gitignore").read_text().splitlines()
    assert "**/agentic_project_memory" in (ROOT / ".dockerignore").read_text().splitlines()


def test_fresh_git_checkout_keeps_local_inputs_out_of_index(tmp_path: Path) -> None:
    """Ordinary staging leaves synthetic private inputs out of the Git index.

    Parameters
    ----------
    tmp_path : Path
        Disposable checkout with no user-provided ignore rules.
    """
    git = [
        "git",
        "-C",
        str(tmp_path),
        "-c",
        "core.excludesFile=",
    ]
    subprocess.run(
        [*git, "init", "--template="], check=True, capture_output=True, timeout=HANG_GUARD_SECONDS
    )
    shutil.copyfile(ROOT / ".gitignore", tmp_path / ".gitignore")
    private_paths = (
        ".env.local",
        "build/.env.example",
        "nested/examples/.env.example",
        "AGENTS.md",
        "docs/reference/" + "CLAU" + "DE.md",
        "nested/.coordination/run.json",
        "nested/.rigor-native-primary/receipt.json",
        "nested/agentic_project_memory/memory_index.md",
        "nested/docs/internal/.env.example",
        "nested/tools/.internal/hygiene/check.txt",
    )
    public_paths = (".env.example", "nested/public.md")
    for relative in (*private_paths, *public_paths):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("synthetic staging control\n", encoding="utf-8")
    subprocess.run(
        [*git, "add", "--all"], check=True, capture_output=True, timeout=HANG_GUARD_SECONDS
    )
    staged = subprocess.run(
        [*git, "ls-files", "-z"], check=True, capture_output=True, timeout=HANG_GUARD_SECONDS
    )
    assert set(staged.stdout.decode().split("\0")[:-1]) == {".gitignore", *public_paths}
    for relative in private_paths:
        assert (tmp_path / relative).read_text(encoding="utf-8") == "synthetic staging control\n"


def test_tagged_release_inventories_the_locked_installed_wheel() -> None:
    """The release workflow inventories a real installation and binds its four inputs."""
    job = read_workflow(ROOT / ".github/workflows/build-release.yml")["jobs"]["build"]
    steps = {step["name"]: step for step in job["steps"] if "run" in step}
    inventory = steps["Inventory installed release runtime"]["run"]
    assert 'python -m venv --without-pip "$runtime"' in inventory
    assert "--require-hashes --only-binary=:all: -r requirements/runtime.txt" in inventory
    assert "install --no-index --no-deps dist/*.whl" in inventory
    assert 'python -m pip --python "$runtime" check' in inventory
    assert 'cyclonedx-py environment "$runtime/bin/python"' in inventory
    assert "--sv 1.6 --output-reproducible" in inventory
    assert "zipfile" not in inventory
    manifest = steps["Bind release files to source and checksums"]
    assert manifest["working-directory"] == "dist"
    assert 'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"' in steps["Name the source commit"]["run"]
    assert "sha256sum -- *.whl *.tar.gz *.json SOURCE_COMMIT" in manifest["run"]
    assert "sha256sum --strict --check SHA256SUMS" in manifest["run"]


@pytest.mark.parametrize("distribution", ["wheel", "sdist"])
def test_distribution_build_excludes_real_private_memory(
    tmp_path: Path, distribution: str
) -> None:
    """Actual Hatch archives omit a private canary but retain the public CLI.

    Parameters
    ----------
    tmp_path : Path
        Independent repository and actual archive output directory.
    distribution : str
        Actual wheel or source distribution to build.
    """
    repository = copy_build_inputs(tmp_path / "repository")
    private = repository / "agentic_project_memory"
    private.mkdir(mode=0o700)
    marker = b"private-memory-distribution-regression-canary\n"
    record = private / "memory_index.md"
    record.write_bytes(marker)
    record.chmod(0o600)
    output = tmp_path / "distributions"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            f"--{distribution}",
            "--no-isolation",
            "--outdir",
            str(output),
            str(repository),
        ],
        capture_output=True,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    archives = list(output.iterdir())
    assert len(archives) == 1
    if distribution == "wheel":
        with zipfile.ZipFile(archives[0]) as wheel:
            contents = {name: wheel.read(name) for name in wheel.namelist()}
    else:
        with tarfile.open(archives[0], "r:gz") as sdist:
            contents = {}
            for member in sdist.getmembers():
                assert member.isfile()
                stream = sdist.extractfile(member)
                assert stream is not None
                with stream:
                    contents[member.name] = stream.read()
    assert any(name.endswith("rigor_foundry/cli.py") for name in contents)
    assert all("agentic_project_memory" not in Path(name).parts for name in contents)
    assert all(marker not in payload for payload in contents.values())
    assert record.read_bytes() == marker


def test_build_backend_and_base_image_are_immutable() -> None:
    """Distribution and container builders use exact immutable inputs."""
    with (ROOT / "pyproject.toml").open("rb") as stream:
        project = tomllib.load(stream)
    assert project["build-system"]["requires"] == [
        "hatchling==1.33.0",
        "packaging==26.4",
        "pathspec==1.1.1",
        "pluggy==1.7.0",
        "trove-classifiers==2026.9.21.13",
    ]
    assert project["project"]["license"] == "Apache-2.0 AND AGPL-3.0-or-later"
    assert project["project"]["license-files"] == [
        "LICENSE",
        "NOTICE",
        "LICENSES/AGPL-3.0-or-later.txt",
    ]
    assert project["project"]["version"] == __version__
    assert project["project"]["scripts"] == {"rigor": "rigor_foundry.cli:main"}
    assert (
        "/coverage-residuals.json"
        in project["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    )

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    bases = re.findall(r"^FROM\s+([^\s]+)", dockerfile, re.MULTILINE)
    assert len(bases) == 2
    assert all("@sha256:" in base for base in bases)
    assert "snapshot.debian.org/archive/debian/20261225T202854Z" in dockerfile
    assert "snapshot.debian.org/archive/debian-security/20261224T154318Z" in dockerfile
    # The image runs as the numeric account it creates, and Git's version is exact.
    assert re.findall(r"^USER (.+)$", dockerfile, re.MULTILINE) == ["10001"]
    assert "--uid 10001 rigor" in dockerfile
    assert "--no-install-recommends git=1:2.47.3-0+deb13u1 " in dockerfile
    assert 'CMD ["rigor", "--help"]' in dockerfile
    assert "COPY requirements/bootstrap.txt requirements/bootstrap.txt" in dockerfile
    assert "COPY --chmod=0644 requirements/runtime.txt /tmp/runtime.txt" in dockerfile
    assert (
        "--require-hashes --only-binary=:all: --no-build-isolation -r /tmp/runtime.txt"
        in dockerfile
    )

    assert dockerfile.count("--no-compile") == 2
    assert "--invalidation-mode checked-hash /usr/local/lib/python3.12/site-packages" in dockerfile
    assert "chage --lastday -1 rigor" in dockerfile
    assert "/var/cache/ldconfig/aux-cache" in dockerfile
    assert "/var/log/apt/history.log /var/log/apt/term.log /var/log/dpkg.log" in dockerfile


def test_hash_locks_cover_each_resolved_distribution() -> None:
    """Every non-comment lock entry carries at least one SHA-256 hash."""
    for name in (
        "bootstrap.txt",
        "build.txt",
        "ci.txt",
        "runtime.txt",
        "security.txt",
        "test.txt",
    ):
        text = (ROOT / "requirements" / name).read_text(encoding="utf-8")
        entries = re.split(r"\n(?=[a-zA-Z0-9])", text)
        resolved = [entry for entry in entries if "==" in entry]
        assert resolved, name
        assert all("--hash=sha256:" in entry for entry in resolved), name


def test_ci_lock_covers_python311_conditional_dependencies() -> None:
    """The oldest CI interpreter can install its complete hash-locked graph."""
    lock = (ROOT / "requirements/ci.txt").read_text(encoding="utf-8")
    assert 'backports-tarfile==1.2.0 ; python_version < "3.12"' in lock
    for name in ("backports-tarfile", "importlib-metadata", "zipp"):
        assert re.search(rf"^{name}==[^\n]+\\\n\s+--hash=sha256:", lock, re.MULTILINE)


def _locked_versions() -> dict[str, tuple[str, str]]:
    """Return each locked distribution's version and the first lock that names it.

    Semgrep's lock is left out: it fills an environment of its own, with older pins.

    Returns
    -------
    dict[str, tuple[str, str]]
        Version and lock file by normalised name.
    """
    versions: dict[str, tuple[str, str]] = {}
    for path in sorted((ROOT / "requirements").glob("*.txt")):
        if path.name == "semgrep.txt":
            continue
        lock = path.read_text(encoding="utf-8")
        for name, version in re.findall(r"^([\w.-]+)==([^\s;\\]+)", lock, re.MULTILINE):
            key = canonicalize_name(name)
            previous = versions.setdefault(key, (version, path.name))
            assert previous[0] == version, (key, previous, (version, path.name))
    return versions


def test_hash_locks_share_one_version_per_distribution() -> None:
    """Installs that combine several locks cannot disagree."""
    assert {"cryptography", "pytest", "sigstore", "tree-sitter"} <= _locked_versions().keys()


def test_declared_requirements_accept_the_locked_versions() -> None:
    """The project's dependencies, extras and groups admit the versions the checks run with."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    declared = {
        "build": project["build-system"]["requires"],
        "runtime": project["project"]["dependencies"],
        **project["project"]["optional-dependencies"],
        **project["dependency-groups"],
    }
    locked = _locked_versions()
    refused = [
        (extra, text, version)
        for extra, texts in declared.items()
        for text in texts
        for requirement in [Requirement(text)]
        for version in [locked[canonicalize_name(requirement.name)]]
        if not requirement.specifier.contains(version[0])
    ]
    assert refused == []


def test_container_scan_uses_repository_verified_trivy() -> None:
    """Container CI executes the digest-bound Trivy installer, not its download action."""
    workflow = (ROOT / ".github/workflows/docker.yml").read_text(encoding="utf-8")
    assert "python3 -m tools.install_trivy" in workflow
    assert '"$RUNNER_TEMP/trivy" image' in workflow
    assert "aquasecurity/trivy-action@" not in workflow
    assert "python3 -m tools.install_buildx" in workflow
    assert "docker/setup-buildx-action@" not in workflow
    assert (
        "moby/buildkit@sha256:"
        "806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c" in workflow
    )


def test_container_job_smokes_the_built_image_with_the_local_target() -> None:
    """CI builds the same image it passes to the shared smoke entry point."""
    steps = read_workflow(ROOT / ".github/workflows/docker.yml")["jobs"]["smoke"]["steps"]
    (build,) = (
        step for step in steps if step.get("run") == "docker build --tag rigor-foundry:ci ."
    )
    (smoke,) = (step for step in steps if step.get("run") == "make docker-smoke")
    assert smoke["env"] == {
        "DOCKER_SMOKE_IMAGE": "rigor-foundry:ci",
        "TMPDIR": "${{ runner.temp }}",
    }
    assert steps.index(build) < steps.index(smoke)


def test_the_image_carries_every_licence_of_the_package(tmp_path: Path) -> None:
    """Build the wheel from what the image recipe copies, and read what it names.

    Parameters
    ----------
    tmp_path : Path
        Owned folder in place of the first stage.
    """
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    recipe = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    builder = recipe.partition(" AS builder\n")[2].partition("\nFROM ")[0]
    for line in builder.splitlines():
        if line.startswith("COPY "):
            *sources, target = line.split()[1:]
            for source in sources:
                if (ROOT / source).is_dir():
                    shutil.copytree(ROOT / source, tmp_path / target)
                else:
                    (tmp_path / target).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(ROOT / source, tmp_path / target)
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--no-isolation"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        timeout=HANG_GUARD_SECONDS,
    )
    (wheel,) = (tmp_path / "dist").glob("*.whl")
    with zipfile.ZipFile(wheel) as archive:
        (name,) = (item for item in archive.namelist() if item.endswith(".dist-info/METADATA"))
        metadata = BytesParser().parsebytes(archive.read(name))
        for path in project["license-files"]:
            held = archive.read(name.replace("METADATA", f"licenses/{path}"))
            assert held == (ROOT / path).read_bytes(), path
    assert metadata["License-Expression"] == project["license"]

    steps = read_workflow(ROOT / ".github/workflows/docker.yml")["jobs"]["publish"]["steps"]
    (labels,) = (step["with"]["labels"] for step in steps if step.get("id") == "meta")
    label = "org.opencontainers.image.licenses="
    assert f'LABEL {label}"{project["license"]}"\n' in recipe
    assert labels.splitlines() == [f"{label}{project['license']}"]


def test_an_image_follows_a_published_release_and_is_scanned_before_its_signature() -> None:
    """A pushed tag publishes no image, and no other run for the tag cancels the publication."""
    workflow = read_workflow(ROOT / ".github/workflows/docker.yml")
    assert workflow["on"]["push"] == {"branches": ["main"]}
    assert workflow["on"]["release"] == {"types": ["published"]}
    assert workflow["concurrency"]["cancel-in-progress"] == (
        "${{ !startsWith(github.ref, 'refs/tags/') }}"
    )
    jobs = workflow["jobs"]
    assert "github.event_name == 'release'" in jobs["publish"]["if"].split(" && ")
    assert (jobs["sign"]["needs"], jobs["verify"]["needs"]) == ("publish", ["publish", "sign"])
    names = [step.get("name") for step in jobs["publish"]["steps"]]
    scan = jobs["publish"]["steps"][
        names.index("Scan the published image and list its contents (SBOM)")
    ]
    assert scan["env"] == {
        "IMAGE": "ghcr.io/anulum/rigor-foundry@${{ steps.build.outputs.digest }}"
    }
    assert (
        '" image --exit-code 1 --ignore-unfixed --severity CRITICAL,HIGH "$IMAGE"' in scan["run"]
    )


def test_the_image_is_signed_apart_from_its_build_and_then_checked() -> None:
    """Only one job may sign; it runs nothing of the repository and signs one digest."""
    jobs = read_workflow(ROOT / ".github/workflows/docker.yml")["jobs"]
    assert [name for name, job in jobs.items() if "id-token" in job.get("permissions", {})] == [
        "sign"
    ]
    sign, verify = jobs["sign"], jobs["verify"]
    assert sign["permissions"] == {
        "attestations": "write",
        "contents": "read",
        "id-token": "write",
        "packages": "write",
    }
    used = [step["uses"].split("@")[0] for step in sign["steps"] if "uses" in step]
    assert "actions/checkout" not in used
    signature, tags = (step["run"] for step in sign["steps"] if "run" in step)
    assert signature == 'cosign sign --yes "$IMAGE@$IMAGE_DIGEST"'
    assert tags == sign["steps"][-1]["run"]
    subjects = [step["with"] for step in sign["steps"] if "/attest" in step.get("uses", "")]
    digest = "${{ needs.publish.outputs.digest }}"
    assert [subject["subject-digest"] for subject in subjects] == [digest, digest]
    assert all(subject["push-to-registry"] is True for subject in subjects)
    assert sign["env"] == verify["env"]
    assert verify["needs"] == ["publish", "sign"]
    assert "write" not in verify["permissions"].values()


@pytest.mark.parametrize("job", ["referrers", "verify"])
def test_an_image_needs_its_signature_provenance_and_inventory(job: str) -> None:
    """The throwaway image and the published one pass the same check."""
    steps = read_workflow(ROOT / ".github/workflows/docker.yml")["jobs"][job]["steps"]
    script = "\n".join(step.get("run", "") for step in steps)
    assert "cosign verify " in script
    assert "python3 -m tools.check_image_referrers " in script
    for kind in KINDS:
        assert f"--require {kind}" in script


def test_the_smoke_of_the_wheel_accepts_the_public_contract() -> None:
    """What the hosted job asks of the installed wheel holds for this package too."""
    lines = [
        line
        for job in ci_jobs(ROOT).values()
        for step in job.get("steps", [])
        for line in step.get("run", "").splitlines()
        if "public_api_contract_errors" in line
    ]
    assert len(lines) == 1
    interpreter, option, program = shlex.split(lines[0])
    assert (interpreter, option) == ("/tmp/rigor-wheel/bin/python", "-c")
    assert 'public_api_manifest()["schema_version"] == "1.1"' in program
    completed = subprocess.run(
        [sys.executable, option, program],
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 0, completed.stderr


def test_ci_grants_user_namespaces_only_to_bubblewrap() -> None:
    """Ubuntu CI keeps global mediation and grants only the bwrap user namespace."""
    jobs = ci_jobs(ROOT)
    workflow = "\n".join(
        step.get("run", "") for job in jobs.values() for step in job.get("steps", [])
    )
    assert "/tmp/rigor-wheel/bin/rigor --version" in workflow
    assert "cd /tmp/rigor-source-e2e" in workflow
    assert "/tmp/rigor-wheel/bin/rigor source-capture" in workflow
    assert "/tmp/rigor-wheel/bin/rigor source-verify" in workflow
    assert "SourceVerification.from_dict" in workflow
    assert "verification.verified_value is True" in workflow
    assert "/tmp/rigor-wheel/bin/rigor bootstrap --root ." in workflow
    assert 'git commit -m "test: track installed-wheel adopter policy"' in workflow
    assert "/tmp/rigor-wheel/bin/rigor cra-bootstrap --root ." in workflow
    assert "/tmp/rigor-wheel/bin/rigor sbom-import --root ." in workflow
    assert "/tmp/rigor-wheel/bin/rigor sbom-status --root ." in workflow
    assert 'document["drift"]["drifted"] is False' in workflow
    assert "/tmp/rigor-wheel/bin/rigor scan --root ." in workflow
    assert "/tmp/rigor-wheel/bin/rigor sarif --report /tmp/rigor-adopter-report.json" in workflow
    assert 'document["version"] == "2.1.0"' in workflow
    (smoke,) = (
        step["run"]
        for job in jobs.values()
        for step in job.get("steps", [])
        if step.get("name") == "Smoke installed wheel outside checkout"
    )
    leave_checkout = smoke.index("\ncd /tmp\n")
    for pin in (
        'schema_url="$(python -m tools.sarif_schema_pin url)"',
        'schema_sha256="$(python -m tools.sarif_schema_pin sha256)"',
    ):
        # The pin is a checkout tool: it must be read before the step leaves the checkout.
        assert smoke.index(pin) < leave_checkout
    assert '--output /tmp/sarif-schema-2.1.0.json "$schema_url"' in smoke
    assert '"$schema_sha256" /tmp/sarif-schema-2.1.0.json | sha256sum --check --strict' in smoke
    assert smoke.count("tools.sarif_schema_pin") == 2
    assert "Draft4Validator(schema).validate(document)" in workflow
    assert "stat -c '%a' docs/internal/TODO.md" in workflow
    assert "test ! -e docs/internal/reviews.json" in workflow
    assert set(jobs) == {
        "quality",
        "native",
        "native-primary",
        "native-quality",
        "shard-plan",
        "test",
        "test-types",
        "test-coverage",
        "shard-timings",
        "coverage",
        "distribution",
        "vscode",
        "vscode-native",
        "vscode-host",
    }
    assert all(
        job["runs-on"] == "ubuntu-24.04"
        for name, job in jobs.items()
        if name not in {"native", "native-primary", "vscode-native", "vscode-host"}
    )
    assert jobs["native-primary"]["runs-on"] == "windows-latest"
    assert jobs["native"]["runs-on"] == "${{ matrix.runner }}"
    assert jobs["vscode-native"]["runs-on"] == "windows-2025"
    assert jobs["vscode-host"]["runs-on"] == "${{ matrix.runner }}"
    host_profiles = json.loads((ROOT / "editors/vscode/native/editor-hosts.json").read_text())
    assert jobs["vscode-host"]["strategy"]["matrix"]["include"] == host_profiles["profiles"]
    assert workflow.count("profile bwrap /usr/bin/bwrap flags=(unconfined)") == 3
    assert workflow.count("sudo apparmor_parser --replace /etc/apparmor.d/bwrap") == 3
    profiles = [
        body.strip()
        for body in re.findall(
            r"profile bwrap /usr/bin/bwrap flags=\(unconfined\) \{\n(?P<body>.*?)\n[ \t]*\}",
            workflow,
            re.DOTALL,
        )
    ]
    assert profiles == ["userns,"] * 3
    assert workflow.count('apparmor_restrict_unprivileged_userns)" = 1') == 3
    assert workflow.count("/usr/bin/bwrap --version") == 3
    assert workflow.count("/usr/bin/dpkg-query --show") == 6
    assert workflow.count("0.9.0-1ubuntu0.3") == 3
    assert workflow.count("python3 -m tools.install_bubblewrap") == 3
    assert workflow.count("e318903862396f96de3df57264e0158682b952fd3fb53ac23d876413e7b30f71") == 3
    assert "apt-get install" not in workflow
    # The test shards install the pinned strace by its own verified installer only.
    assert workflow.count("python3 -m tools.install_strace --destination-dir") == 2
    assert workflow.count("python3 -m tools.install_strace --verify-installed") == 2
    assert workflow.count("--disable-userns --assert-userns-disabled") == 6
    assert workflow.count("/usr/bin/unshare --user -- /usr/bin/true") == 3
    assert workflow.count("--symlink usr/bin /bin --symlink usr/lib /lib") == 6
    assert workflow.count("--symlink usr/lib64 /lib64") == 6
    assert workflow.count("--clearenv -- /usr/bin/true") == 3
    assert workflow.count("python -m tools.install_trivy") == 2
    assert workflow.count("python -m tools.install_osv_scanner") == 2
    assert (
        workflow.count(
            "python -m pip install --require-hashes --no-build-isolation -r requirements/security.txt"
        )
        == 2
    )
    assert workflow.index("python -m tools.install_trivy") < workflow.index(
        "python -m tools.run_test_shard --index"
    )
    assert workflow.index("python -m tools.install_osv_scanner") < workflow.index(
        "python -m tools.run_test_shard --index"
    )
    assert "apparmor_restrict_unprivileged_userns=0" not in workflow
    assert "sysctl -w" not in workflow
    assert "apparmor_parser --remove" not in workflow
    assert "--no-sandbox" not in workflow
    assert "--disable-setuid-sandbox" not in workflow


@pytest.mark.parametrize(
    "workflow",
    [
        ".github/workflows/ci-quality.yml",
        ".github/workflows/ci-tests.yml",
        ".github/workflows/ci-vscode.yml",
        ".github/workflows/ci-distribution.yml",
        ".github/workflows/docs.yml",
        ".github/workflows/pre-commit.yml",
        ".github/workflows/security.yml",
        ".github/workflows/build-release.yml",
        ".github/workflows/publish.yml",
        ".github/workflows/fuzz.yml",
        "action.yml",
    ],
)
def test_actual_install_environments_prime_locked_build_backends(workflow: str) -> None:
    """Every real Python lock consumer first installs its bootstrap in that interpreter.

    Parameters
    ----------
    workflow : str
        Actual maintained workflow or distributable consumer Action definition.
    """
    document = read_workflow(ROOT / workflow)
    jobs = document["jobs"].values() if "jobs" in document else [document["runs"]]
    for job in jobs:
        primed: set[str] = set()
        cached_python = False
        for step in job.get("steps", []):
            settings = step.get("with", {})
            if (
                step.get("uses", "").startswith("actions/setup-python@")
                and settings.get("cache") == "pip"
            ):
                cached_python = True
                assert (
                    "requirements/bootstrap.txt" in settings["cache-dependency-path"].splitlines()
                )
            script = step.get("run", "").replace("\\\n", "")
            for line in script.splitlines():
                if not re.match(r'\s*(?:"[^"]+"|\S+) -m pip install\b', line):
                    continue
                command = shlex.split(line, comments=True)
                if "--require-hashes" not in command:
                    continue
                if any(token.endswith("requirements/bootstrap.txt") for token in command):
                    primed.add(command[0])
                else:
                    assert command[0] in primed, (workflow, line)
                    assert "--no-build-isolation" in command, (workflow, line)
        if cached_python or workflow == "action.yml":
            assert primed, workflow


@pytest.mark.parametrize(
    "path", sorted((ROOT / ".github/workflows").glob("*.yml")), ids=lambda path: path.stem
)
def test_every_hosted_install_is_pinned_or_takes_a_built_wheel(path: Path) -> None:
    """Scorecard reports each other form, also an install from the checkout itself.

    Parameters
    ----------
    path : Path
        One maintained workflow.
    """
    word = r'(?:"[^"]+"|\S+)'
    for job in read_workflow(path)["jobs"].values():
        for step in job.get("steps", []):
            for line in step.get("run", "").replace("\\\n", "").splitlines():
                if not re.match(rf"\s*{word} -m (?:uv )?pip (?:--python {word} )?install\b", line):
                    continue
                command = shlex.split(line, comments=True)
                wheel = "--no-deps" in command and command[-1].endswith("/*.whl")
                assert wheel or "--require-hashes" in command, (path.name, line)
