<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — tutorial: from a finding to its repair
-->

# From a finding to its repair

RigorFoundry reports candidates, and a person decides what each one means. This tutorial
takes one candidate the whole way: from the scan through a review to the repair, and to the
comparison that shows it gone. It needs Python, Git and the `rigor-foundry` package.

The examples below are one program. Copy them into a file in this order, or type them into
one Python session. They work in a temporary folder and touch nothing else.

## Make a project with a fault

The project has one module. Its `except` without a type hides every error: a missing file,
a typing mistake in the settings, even an interrupt from the keyboard.

```python
import subprocess
import tempfile
from pathlib import Path

folder = tempfile.TemporaryDirectory()
project = Path(folder.name) / "project"
module = project / "src" / "settings.py"
module.parent.mkdir(parents=True)
module.write_text(
    """# SPDX-License-Identifier: MIT
import json


def load(path):
    try:
        with open(path, encoding="utf-8") as file:
            return json.load(file)
    except:
        return {}
""",
    encoding="utf-8",
)


def git(*arguments: str) -> None:
    """Run Git in the project with a sample author."""
    author = ("-c", "user.name=Ada", "-c", "user.email=ada@example.invalid")
    subprocess.run(["git", *author, *arguments], cwd=project, check=True, capture_output=True)


git("init")
git("add", ".")
git("commit", "--message", "Load the settings")
```

## Scan it

A scan reads the project and changes nothing. Each candidate names the rule that found it,
the place and the reason.

```python
from rigor_foundry import scan_repository

before = scan_repository(project)
for candidate in before.candidates:
    print(candidate.rule_id, candidate.path, candidate.line, candidate.rationale)

(finding,) = [item for item in before.candidates if item.rule_id == "RL001-bare-except"]
assert finding.path == "src/settings.py"
```

The other candidates are questions that a new project has not answered yet: the module has no
test, and nobody has decided which audit domains apply. They stay in the report until you
answer them.

## Review the candidate

`review_templates` prepares one record per candidate. Each begins as `needs-evidence`,
because a rule can suspect a fault and cannot judge it.

```python
from rigor_foundry import review_templates, validate_reviews

reviews = review_templates(before)
assert {review.decision for review in reviews} == {"needs-evidence"}
```

You read the code and agree with the rule. The severity is yours to choose, from the most
urgent to the least; here it is the third. But a `valid` finding needs more than your word:

```python
from dataclasses import replace
from typing import get_args

from rigor_foundry.models import Severity

(template,) = [review for review in reviews if review.candidate_id == finding.candidate_id]
claim = replace(template, decision="valid", severity=get_args(Severity)[2])
for problem in validate_reviews(before, (claim,)):
    print(problem)
assert validate_reviews(before, (claim,))
```

The printed lines say what is missing: who reviewed it and when, the reason, the evidence, an
owner, a title and the condition under which the finding is closed. With them the record is
complete:

```python
review = replace(
    claim,
    reviewer="Ada",
    reviewed_at="2026-12-24T09:00:00Z",
    rationale="A settings file with a typing mistake loads as an empty dictionary.",
    evidence=("src/settings.py: load() returns {} for a file that holds only '{'",),
    owner="settings",
    title="Let load() report settings that it cannot read",
    acceptance_gates=("a test loads a broken file and expects an error",),
    reopen_triggers=("load() changes",),
)
assert validate_reviews(before, (review,)) == ()
```

The record belongs to this report. Its digest is in the record, so the review does not
silently carry over to other code:

```python
assert review.report_digest == before.report_digest
```

## Repair the fault and compare

Name the one error that means "no settings yet" and let every other error through:

```python
source = module.read_text(encoding="utf-8")
module.write_text(source.replace("except:", "except FileNotFoundError:"), encoding="utf-8")
git("commit", "--all", "--message", "Report settings that cannot be read")

after = scan_repository(project)
```

`compare_reports` says what the repair changed. The finding is resolved, and nothing new has
appeared:

```python
from rigor_foundry.report_diff import compare_reports

difference = compare_reports(before, after)
assert difference.resolved_candidate_ids == (finding.candidate_id,)
assert difference.appeared_candidate_ids == ()
folder.cleanup()
```

## Go on

- [First repository](../getting-started.md) sets up a policy and a ledger of your own and
  shows the same steps on the command line.
- [CLI](../cli.md) describes `rigor scan`, `rigor validate-review` and `rigor report-diff`.
- [Consumer integrations](../integrations.md) puts the scan into your CI.
