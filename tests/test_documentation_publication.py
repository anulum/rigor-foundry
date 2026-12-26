# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Documentation publication boundary tests
"""Build the real documentation with private records outside the public surface."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import yaml
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.ci_workflows import ci_jobs, read_workflow


def test_documentation_build_preserves_private_records(tmp_path: Path) -> None:
    """The public site displays its licence and excludes private source records."""
    repository = tmp_path / "repository"
    repository.mkdir()
    tracked = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--", "docs", "mkdocs.yml", "overrides"],
        check=True,
        capture_output=True,
        timeout=HANG_GUARD_SECONDS,
    )
    paths = {Path(raw.decode()) for raw in tracked.stdout.split(b"\0")[:-1]}
    paths.add(Path("docs/ci-testing.md"))
    for tracked_path in sorted(paths):
        source = ROOT / tracked_path
        assert source.is_file() and not source.is_symlink()
        target = repository / tracked_path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)

    markers = {
        "agentic_project_memory/memory_index.md": b"MEMORYPRIVATECANARY791643\n",
        "docs/internal/publication_canary.md": b"INTERNALPRIVATECANARY582137\n",
        "docs/reference/AGENTS.md": b"RULEPRIVATECANARY210561\n",
        "docs/reference/.env.local": b"ENVPRIVATECANARY726495\n",
        "docs/reference/tools/.internal/hygiene/record.txt": b"TOOLPRIVATECANARY814371\n",
        "docs/reference/agentic_project_memory/memory_index.md": b"LOCALMEMORYCANARY215526\n",
    }
    before = {}
    for relative, marker in markers.items():
        record = repository / relative
        record.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        record.write_bytes(marker)
        record.chmod(0o600)
        before[relative] = (record.read_bytes(), record.stat())

    build = subprocess.run(
        [
            os.environ.get("RIGOR_DOCUMENTATION_PYTHON", sys.executable),
            "-m",
            "mkdocs",
            "build",
            "--strict",
        ],
        cwd=repository,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert build.returncode == 0, build.stderr[-4000:]
    site = repository / "site"
    homepage = (site / "index.html").read_text(encoding="utf-8")
    security_policy = "https://github.com/anulum/rigor-foundry/security/policy"
    support_policy = "https://github.com/anulum/rigor-foundry/blob/main/SUPPORT.md"
    assert f'href="{support_policy}"' in homepage
    assert f'href="{security_policy}"' in homepage
    assert f'href="{security_policy}"' in (site / "security/index.html").read_text(
        encoding="utf-8"
    )
    for asset in ("accessibility.css", "accessibility.js"):
        asset_path = Path("assets") / asset
        assert (site / asset_path).read_bytes() == (repository / "docs" / asset_path).read_bytes()
        for page in site.rglob("*.html"):
            link = os.path.relpath(site / asset_path, page.parent).replace(os.sep, "/")
            if page.name == "404.html":
                link = f"/rigor-foundry/{asset_path.as_posix()}"
            attribute = "href" if asset.endswith(".css") else "src"
            assert f'{attribute}="{link}"' in page.read_text(encoding="utf-8")
    _, footer_open, after_open = homepage.partition("<footer ")
    footer, footer_close, _ = after_open.partition("</footer>")
    assert footer_open and footer_close
    assert re.search(r"© 1996–20\d\d Miroslav Šotek", footer)
    assert (
        '<a href="https://github.com/anulum/rigor-foundry/blob/main/LICENSE">Apache-2.0</a>'
        in footer
    )
    search = json.loads((site / "search/search_index.json").read_text())
    assert search["docs"]
    assert any("RigorFoundry" in item["text"] for item in search["docs"])
    files = [path for path in site.rglob("*") if path.is_file()]
    assert files
    for path in files:
        assert not path.is_symlink()
        assert not {
            "internal",
            ".internal",
            "agentic_project_memory",
            "AGENTS",
            ".env.local",
        } & set(path.relative_to(site).parts)
        content = path.read_bytes()
        assert all(marker.strip() not in content for marker in markers.values())
    for relative, (content, status) in before.items():
        record = repository / relative
        assert record.read_bytes() == content
        assert stat.S_IMODE(record.stat().st_mode) == 0o600
        assert record.stat().st_mtime_ns == status.st_mtime_ns
        assert record.stat().st_ino == status.st_ino


def test_public_issue_routes_point_to_the_private_reporting_policy() -> None:
    """Check the actual GitHub chooser and both forms against the public policy."""
    directory = ROOT / ".github/ISSUE_TEMPLATE"
    security_policy = "https://github.com/anulum/rigor-foundry/security/policy"
    configuration = yaml.safe_load((directory / "config.yml").read_text(encoding="utf-8"))
    assert configuration["blank_issues_enabled"] is False
    links = {entry["name"]: entry["url"] for entry in configuration["contact_links"]}
    assert links["Security vulnerability"] == security_policy
    for filename, label in (("bug_report.yml", "bug"), ("feature_request.yml", "enhancement")):
        form = yaml.safe_load((directory / filename).read_text(encoding="utf-8"))
        notice = form["body"][0]
        assert notice["type"] == "markdown"
        assert f"[security policy]({security_policy})" in notice["attributes"]["value"]
        assert "Keep credentials and non-public evidence private." in notice["attributes"]["value"]
        assert set(form["labels"]) == {label, "needs-triage"}
    policy = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "(mailto:protoscience@anulum.li)" in policy
    assert "(https://github.com/anulum/rigor-foundry/security/advisories/new)" in policy


def test_exhaustive_job_installs_documentation_dependencies() -> None:
    """The job exercising the real privacy build installs its locked renderer."""
    workflow = {"jobs": ci_jobs(ROOT)}
    steps = workflow["jobs"]["test"]["steps"]
    install = next(
        step for step in steps if step.get("name") == "Install hash-locked test environment"
    )
    commands = install["run"].splitlines()
    create = 'python -m venv "$RUNNER_TEMP/rigor-docs-venv"'
    install_locked = '"$RUNNER_TEMP/rigor-docs-venv/bin/python" -m pip install --require-hashes'
    bootstrap = f"{install_locked} -r requirements/bootstrap.txt"
    provision = f"{install_locked} --no-build-isolation -r requirements/ci.txt"
    assert commands.index(create) < commands.index(bootstrap) < commands.index(provision)
    suite = next(step for step in steps if step.get("name") == "Run exhaustive CI-owned suite")
    assert (
        suite["env"]["RIGOR_DOCUMENTATION_PYTHON"]
        == "${{ runner.temp }}/rigor-docs-venv/bin/python"
    )
    setup = next(
        step for step in steps if step.get("uses", "").startswith("actions/setup-python@")
    )
    cache_paths = setup["with"]["cache-dependency-path"].splitlines()
    assert {"requirements/bootstrap.txt", "requirements/ci.txt"}.issubset(cache_paths)
    lock = (ROOT / "requirements/ci.txt").read_text()
    assert "\nmkdocs==" in lock
    assert "\nmkdocs-material==" in lock


def test_every_page_is_checked_before_the_site_is_uploaded() -> None:
    """The build job builds, installs axe-core, judges the pages and only then uploads."""
    steps = read_workflow(ROOT / ".github/workflows/docs.yml")["jobs"]["build"]["steps"]
    commands = [step.get("run", step.get("uses", "")) for step in steps]
    order = (
        "mkdocs build --strict",
        "install axe.min.js",
        "check_accessibility",
        "upload-artifact",
    )
    places = [next(n for n, text in enumerate(commands) if part in text) for part in order]
    assert places == sorted(places)
    assert not any("if" in steps[place] for place in places[:-1])


def test_documentation_uploads_are_bounded_to_the_site_and_the_release_archive() -> None:
    """Changing the approved output/upload roots requires a new boundary review."""
    configuration = (ROOT / "mkdocs.yml").read_text()
    assert "docs_dir:" not in configuration
    assert "site_dir:" not in configuration
    workflow = (ROOT / ".github/workflows/docs.yml").read_text()
    producer = "      - run: python -m mkdocs build --strict\n"
    assert workflow.count(producer) == 1
    uploads = [
        (step["with"]["name"], step["with"]["path"], step["with"]["if-no-files-found"])
        for job in yaml.safe_load(workflow)["jobs"].values()
        for step in job.get("steps", ())
        if step.get("uses", "").startswith("actions/upload-artifact@")
    ]
    assert uploads == [
        ("rigor-foundry-site", "site", "error"),
        ("rigor-foundry-archive", "${{ runner.temp }}/archive", "error"),
    ]
    assert workflow.index(producer) < workflow.index("uses: actions/upload-artifact@")
    assert workflow.count("          name: rigor-foundry-site\n          path: site\n") == 2
    assert "    needs: build\n" in workflow
    assert '          cp --archive site/. "$PAGES_DIR/"\n' in workflow
