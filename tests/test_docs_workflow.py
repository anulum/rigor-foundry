# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — documentation deployment workflow contract
"""Check the declared documentation workflow permissions, generated-content guards and action pins."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository

from tools.ci_workflows import read_workflow

_ROOT = Path(__file__).resolve().parents[1]
_WORKFLOW = _ROOT / ".github" / "workflows" / "docs.yml"


def test_docs_workflow_has_read_only_build_and_bounded_branch_writer() -> None:
    """Check declared read-only build permissions and the restricted non-PR documentation writer."""
    workflow = _WORKFLOW.read_text(encoding="utf-8")
    assert "permissions:\n  contents: read" in workflow
    assert "permissions:\n      contents: write" in workflow
    assert "if: github.event_name != 'pull_request'" in workflow
    assert "persist-credentials: false" in workflow
    assert "retention-days: 1" in workflow
    assert "refs/heads/gh-pages:refs/remotes/origin/gh-pages" in workflow
    assert "switch --orphan gh-pages" in workflow
    assert 'git -C "$PAGES_DIR" push origin gh-pages' in workflow
    assert "push --force" not in workflow
    assert "x-access-token" not in workflow
    assert "secrets." not in workflow


def test_docs_workflow_rejects_unbounded_generated_content() -> None:
    """Require declared index, symlink and nested-Git checks before publishing generated docs."""
    workflow = _WORKFLOW.read_text(encoding="utf-8")
    assert "test -f site/index.html" in workflow
    assert 'test -z "$(find site -type l -print -quit)"' in workflow
    assert 'test -z "$(find site -name .git -print -quit)"' in workflow
    assert 'test -f "$PAGES_DIR/index.html"' in workflow
    assert ': > "$PAGES_DIR/.nojekyll"' in workflow


def test_docs_workflow_uses_only_immutable_action_revisions() -> None:
    """Require complete action commit pins and reject the undeclared Pages deployment actions."""
    workflow = _WORKFLOW.read_text(encoding="utf-8")
    action_refs = re.findall(r"uses: [^@\n]+@([^\s#]+)", workflow)
    assert action_refs
    assert all(re.fullmatch(r"[0-9a-f]{40}", reference) for reference in action_refs)
    assert "actions/deploy-pages" not in workflow
    assert "actions/upload-pages-artifact" not in workflow


def _publish(tmp_path: Path, started_at: str) -> tuple[GitRepository, int, str]:
    """Run the publishing step as it is, against a real remote repository on disk.

    The remote has two commits: ``v1.0.0`` and, after it, ``main``. The step runs for the one
    that is named. The remote, the exit code and the output are returned.
    """
    origin = GitRepository.create(tmp_path / "origin")
    origin.write_text("README.md", "source\n")
    origin.commit()
    origin.git_command("tag", "v1.0.0")
    origin.write_text("README.md", "newer source\n")
    origin.commit()
    commit = origin.git_command("rev-parse", started_at).stdout.strip()
    origin.git_command("checkout", "-q", "--orphan", "gh-pages")
    origin.git_command("rm", "-r", "-q", "--force", ".")
    for page in ("index.html", "old/index.html", "releases/v1.1.0/index.html"):
        origin.write_text(page, f"{page} before\n")
    origin.commit()
    origin.git_command("checkout", "-q", "main")
    checkout = tmp_path / "checkout"
    origin.git_command("clone", "-q", str(origin.root), str(checkout))
    (checkout / "site").mkdir()
    (checkout / "site" / "index.html").write_text("after\n", encoding="utf-8")
    (step,) = (
        step
        for step in read_workflow(_WORKFLOW)["jobs"]["deploy"]["steps"]
        if step.get("name") == "Publish the bounded gh-pages branch"
    )
    environment = {
        "GH_TOKEN": "unused",
        "GITHUB_SHA": commit,
        "PAGES_DIR": str(tmp_path / "pages"),
        "RUNNER_TEMP": str(tmp_path),
    }
    published = subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=checkout,
        env={**os.environ, **environment},
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    return origin, published.returncode, published.stdout


def test_a_new_site_of_main_keeps_the_pages_of_the_releases(tmp_path: Path) -> None:
    """The run of the newest commit replaces the pages of ``main`` and nothing else."""
    origin, code, _ = _publish(tmp_path, "main")
    assert code == 0
    files = origin.git_command("ls-tree", "-r", "--name-only", "gh-pages").stdout.split()
    assert files == [".nojekyll", "index.html", "releases/v1.1.0/index.html"]
    assert origin.git_command("show", "gh-pages:index.html").stdout == "after\n"


def test_an_older_commit_never_replaces_the_newer_site(tmp_path: Path) -> None:
    """A run for a tag, or an old run that is started again, changes no page and says why."""
    origin, code, output = _publish(tmp_path, "v1.0.0")
    main = origin.git_command("rev-parse", "main").stdout.strip()
    old = origin.git_command("rev-parse", "v1.0.0").stdout.strip()
    assert code == 1
    assert f"::error::The site shows main, and main is at {main}, not at {old}\n" in output
    assert origin.git_command("show", "gh-pages:index.html").stdout == "index.html before\n"


def test_the_pages_of_a_release_are_built_without_a_right_to_write() -> None:
    """The job that may write installs nothing and only takes what the other one prepared."""
    jobs = read_workflow(_WORKFLOW)["jobs"]
    archive, addition = jobs["archive"], jobs["add-archive"]
    assert "permissions" not in archive
    assert "github.event_name == 'release'" in archive["if"]
    assert (addition["needs"], addition["permissions"]) == ("archive", {"contents": "write"})
    scripts = [step["run"] for step in addition["steps"] if "run" in step]
    assert scripts == [
        "python3 -m tools.docs_release_archive apply --site site "
        '--prepared "$RUNNER_TEMP/archive"',
        "git push origin gh-pages",
    ]
    assert not any("setup-python" in step.get("uses", "") for step in addition["steps"])
    assert jobs["build"]["if"] == "github.event_name != 'release'"
    assert jobs["deploy"]["needs"] == "build"
