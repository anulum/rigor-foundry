# Fuzzing

RigorFoundry parses untrusted, content-addressed audit records — reports,
candidates, review ledgers, and policies — that may arrive from other tools or
adopters. Every parser is contractually **fail-closed**: hostile or malformed
input must raise `ValueError`, never crash with an unexpected exception or hang.
Coverage-guided fuzzing verifies that contract continuously.

## Harness

The `fuzz/` directory holds [Atheris](https://github.com/google/atheris)
coverage-guided fuzz targets, one per untrusted-input parser:

| Target | Parser under test |
| --- | --- |
| `fuzz/fuzz_audit_report.py` | `AuditReport.from_dict` |
| `fuzz/fuzz_candidate.py` | `Candidate.from_dict` |
| `fuzz/fuzz_audit_policy.py` | `AuditPolicy.from_json` |
| `fuzz/fuzz_review_record.py` | `ReviewRecord.from_dict` |

Each target feeds fuzzer-derived bytes across the JSON boundary through the
shared helpers in `fuzz/_record_fuzz.py`. The helpers tolerate only the
contractual failure modes — `ValueError` (its fail-closed contract, of which
`UnicodeDecodeError` and `json.JSONDecodeError` are subclasses) and
`RecursionError` (CPython's bounded response to deeply nested input). Any other
exception propagates so the fuzzer records it as a genuine robustness finding.

Random bytes are hardly ever a JSON object, so changed bytes alone never get past the first
check of a parser. Each target therefore starts from a record that its parser accepts
(`fuzz/seed_records.py`) and changes one to three of its values at a time: it replaces,
removes, adds or edits them and keeps the input JSON (`fuzz/record_mutation.py`). One change
in eight is made to the bytes, for the layer that decodes JSON.

## Running locally

Use Python 3.14.11 for the hash-locked fuzzing environment. Atheris 3.1.0
supports Python 3.11–3.14; the fuzzing toolchain is separate from the primary
application interpreter. Install its build backends and runtime dependencies
before running a target for a bounded time:

```bash
python3.14 -m venv .fuzz-venv
source .fuzz-venv/bin/activate
python -m pip install --require-hashes -r requirements/bootstrap.txt
python -m pip install --require-hashes --no-build-isolation -r requirements/runtime.txt -r requirements/fuzz.txt
python -m pip install --no-build-isolation --no-deps .
python fuzz/fuzz_audit_report.py -max_total_time=60
python -m tools.run_fuzz_targets --seconds 60
```

The last command runs every target. It fails when a target crashes, and also when it covers
fewer points than its floor in `tools/run_fuzz_targets.py`, because a target that does not
reach its parser ends without a crash as well.

A crash writes a reproducer file to the working directory; replay it by passing
the file as an argument.

## Continuous integration

The `Fuzz` workflow (`.github/workflows/fuzz.yml`) runs every target for one
minute on Python 3.14.11 on each pull request, on `main`, and on a weekly schedule. The job
fails on any crash and on a target below its floor. The targets are not `pytest` tests and are not
collected by the suite; they exercise the parsers as adversarial input handlers
rather than as behavioural unit tests.

The workflow `ClusterFuzzLite` (`.github/workflows/clusterfuzzlite.yml`) fuzzes for longer.
It builds the same targets with AddressSanitizer in the image of `.clusterfuzzlite` and runs
them for half an hour every week, and for five minutes on a pull request. Each weekly run
starts from the inputs that the run before kept, and a monthly run reduces them to those that
add coverage. An input that crashes a target fails the job and is kept as an artifact of the
run.

In that image libFuzzer is loaded before Atheris and does not see the changes of
`fuzz/record_mutation.py`, so it only changes bytes. `fuzz/write_seed_corpora.py` therefore
gives each packaged target its accepted record as the first input. The build then runs every
target for five seconds and fails when one does not reach half of its floor.

The same build works with Docker alone:

```bash
docker build --tag rigor-foundry:fuzz --file .clusterfuzzlite/Dockerfile .
docker run --rm --env FUZZING_LANGUAGE=python --env SANITIZER=address \
  --volume rigor-foundry-fuzz:/out rigor-foundry:fuzz
docker run --rm --env PYTHONPATH=src --volume rigor-foundry-fuzz:/out rigor-foundry:fuzz \
  python3 -m tools.run_fuzz_targets --packaged /out --seconds 60
```

The targets lie in a volume, because the container writes as root. `docker volume rm
rigor-foundry-fuzz` and `docker image rm rigor-foundry:fuzz` remove all of it.
