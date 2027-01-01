# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Development commands

PYTHON ?= .venv/bin/python
LOCK_PYTHON ?= $(PYTHON)
UV ?= $(LOCK_PYTHON) -m uv
NPM ?= npm
EDITOR_DIR ?= editors/vscode

.PHONY: bootstrap install lock lock-bootstrap lock-export lint fmt typecheck bandit typos lint-shell lint-formats audit audit-authoring residuals proofs proof-mutants test test-file preflight preflight-fast build docs docs-build docker-build docker-smoke install-hooks clean editor-install editor-check editor-coverage editor-package

install: bootstrap
	$(PYTHON) -m pip install --require-hashes --no-build-isolation -r requirements/ci.txt -r requirements/provenance.txt -r requirements/native.txt
	$(PYTHON) -m pip install --no-build-isolation --no-deps -e .
	$(MAKE) editor-install

bootstrap:
	$(PYTHON) -m pip install --require-hashes -r requirements/bootstrap.txt

editor-install:
	$(NPM) ci --ignore-scripts --engine-strict --prefix "$(EDITOR_DIR)"

# A commit hook inherits the outer repository's Git variables: a pathspec, -a or --git-dir
# commit exports GIT_INDEX_FILE (and GIT_DIR and GIT_WORK_TREE) as absolute paths. The editor
# tests build their own repositories, so their Git must not reach the outer index. They run
# without the variables Git itself clears when it enters another repository.
GIT_LOCAL_ENV_UNSET = $$(git rev-parse --local-env-vars | sed 's/^/-u /')

# The editor tests start "rigor" and "python" from PATH. Both have to be those of $(PYTHON),
# because an older installation elsewhere writes reports that this editor does not read.
RUN_EDITOR = scripts=$$($(PYTHON) -c 'import sysconfig; print(sysconfig.get_path("scripts"))') || exit 2; \
	test -x "$$scripts/rigor" || { echo "No rigor beside $(PYTHON); run 'make install' first." >&2; exit 2; }; \
	env $(GIT_LOCAL_ENV_UNSET) PATH="$$scripts:$$PATH" $(NPM) run

editor-check:
	$(RUN_EDITOR) check --prefix "$(EDITOR_DIR)"

editor-coverage:
	$(RUN_EDITOR) test:coverage --prefix "$(EDITOR_DIR)"

editor-package:
	$(NPM) run package --prefix "$(EDITOR_DIR)"

lock:
	@$(LOCK_PYTHON) -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 11) else "Lock generation requires Python 3.11; set LOCK_PYTHON to a verified 3.11 environment")'
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --output-file requirements/build.txt requirements/build.in
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --output-file requirements/ci.txt requirements/ci.in
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --constraint requirements/ci.txt --output-file requirements/runtime.txt requirements/runtime.in
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --constraint requirements/ci.txt --constraint requirements/runtime.txt --output-file requirements/provenance.txt requirements/provenance.in
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --constraint requirements/ci.txt --output-file requirements/security.txt requirements/security.in
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --constraint requirements/ci.txt --output-file requirements/diffoscope.txt requirements/diffoscope.in
	$(UV) pip compile requirements/semgrep.in --override requirements/semgrep-overrides.in --generate-hashes --python-version 3.11.5 --upgrade --output-file requirements/semgrep.txt
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --constraint requirements/ci.txt --output-file requirements/test.txt requirements/test.in
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --constraint requirements/test.txt --output-file requirements/random-order.txt requirements/random-order.in
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --constraint requirements/ci.txt --output-file requirements/native.txt requirements/native.in
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --constraint requirements/runtime.txt --constraint requirements/test.txt --output-file requirements/test-windows.txt requirements/test-windows.in
	$(MAKE) lock-bootstrap
	$(MAKE) lock-export

lock-bootstrap:
	@$(LOCK_PYTHON) -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 11) else "Lock generation requires Python 3.11; set LOCK_PYTHON to a verified 3.11 environment")'
	$(LOCK_PYTHON) -m piptools compile --allow-unsafe --generate-hashes --strip-extras --upgrade --constraint requirements/ci.txt --output-file requirements/bootstrap.txt requirements/bootstrap.in

# uv writes no licence header, so the header of the old export moves to the new one.
lock-export:
	$(UV) pip compile pyproject.toml --all-extras --group dev --group docs --universal --python-version 3.11.5 --only-binary :all: --constraint requirements/ci.txt --constraint requirements/native.txt --constraint requirements/provenance.txt --constraint requirements/runtime.txt --no-header --format pylock.toml --output-file pylock.new.toml
	head -n 8 pylock.toml | cat - pylock.new.toml > pylock.next.toml
	mv pylock.next.toml pylock.toml
	rm pylock.new.toml
	taplo fmt pylock.toml

lint:
	$(PYTHON) -m ruff check src tools tests fuzz benchmarks
	$(PYTHON) -m ruff format --check src tools tests fuzz benchmarks

fmt:
	$(PYTHON) -m ruff check --fix src tools tests fuzz benchmarks
	$(PYTHON) -m ruff format src tools tests fuzz benchmarks

typecheck:
	$(PYTHON) -m mypy --strict src tools tests fuzz benchmarks
	$(PYTHON) -m basedpyright --warnings --pythonpath "$(PYTHON)"

bandit:
	$(PYTHON) -m bandit -q -c pyproject.toml -r src/rigor_foundry tools

typos:
	$(PYTHON) -m tools.check_typos

lint-shell:
	$(PYTHON) -m tools.check_shell_and_containers

lint-formats:
	$(PYTHON) -m tools.check_text_formats

audit:
	$(PYTHON) -m tools.audit

audit-authoring:
	$(PYTHON) -m tools.audit --strict-authoring

residuals:
	$(PYTHON) -m rigor_foundry residuals-check --root .

# leanchecker 4.36 gave each module a task of its own and closed the files of one while another
# still read them. With one thread the tasks run one after the other.
proofs:
	cd formal/lean && lake build --wfail RigorFormal conformance
	cd formal/lean && LEAN_NUM_THREADS=1 lake env leanchecker RigorFormal
	cd formal/lean && lake env lean Axioms.lean > .lake/axioms.txt
	$(PYTHON) -m tools.check_lean_axioms --report formal/lean/.lake/axioms.txt
	cd formal/lean && lake exe conformance > .lake/conformance.json
	diff -u formal/lean/conformance.json formal/lean/.lake/conformance.json

# Changes each definition of the models, about 110 builds of one to two seconds after make proofs.
proof-mutants:
	$(PYTHON) -m tools.lean_mutation_gate --package formal/lean \
		--proofs "lake build RigorFormal" \
		--table "lake exe conformance" --expected conformance.json \
		RigorFormal/Condition.lean RigorFormal/Ledger.lean RigorFormal/Quorum.lean

test:
	@test "$(ALLOW_LOCAL_FULL_TESTS)" = "1" || { echo "Local full suite blocked; run a focused test-file or use CI."; exit 2; }
	$(PYTHON) -m pytest tests -q --cov=rigor_foundry --cov-branch --cov-report=term-missing --cov-fail-under=98

test-file:
	@test -n "$(TEST)" || { echo "Usage: make test-file TEST=tests/test_name.py"; exit 2; }
	$(PYTHON) -m pytest -q "$(TEST)"

preflight:
	$(PYTHON) -m tools.preflight
	$(MAKE) editor-coverage

preflight-fast:
	$(PYTHON) -m tools.preflight --fast
	$(MAKE) editor-check

build:
	$(PYTHON) -m build --no-isolation
	$(PYTHON) -m tools.check_distribution_metadata --prepare dist/*.whl
	$(PYTHON) -m twine check dist/*

docs:
	$(PYTHON) -m mkdocs serve

docs-build:
	$(PYTHON) -m mkdocs build --strict

docker-build:
	docker build --tag rigor-foundry:local .

docker-smoke:
	@set -eu; \
	fixture=$$(mktemp -d "$${TMPDIR:-/tmp}/rigor-foundry-container-smoke.XXXXXXXX"); \
	trap 'rm -rf -- "$$fixture"' EXIT; \
	trap 'exit 1' HUP INT TERM; \
	umask 022; \
	chmod 0755 "$$fixture"; \
	git_fixture() { \
		env -i PATH="$$PATH" TMPDIR="$$fixture" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git "$$@"; \
	}; \
	git_fixture init --quiet --template= --initial-branch=main "$$fixture"; \
	cp README.md "$$fixture/README.md"; \
	chmod 0644 "$$fixture/README.md"; \
	git_fixture -C "$$fixture" add -- README.md; \
	git_fixture -C "$$fixture" -c user.name='RigorFoundry Smoke' -c user.email=audit-tests@example.invalid \
		commit --quiet -m 'test: container fixture'; \
	mount_source=$$(printf '%s' "$$fixture" | sed 's/"/""/g'); \
	docker run --rm --pull=never --network none --read-only --cap-drop ALL \
		--security-opt no-new-privileges \
		--mount "type=bind,\"src=$$mount_source\",dst=/workspace,readonly" \
		-- "$${DOCKER_SMOKE_IMAGE:-rigor-foundry:local}" scan --root /workspace

install-hooks:
	$(PYTHON) -m pre_commit install --hook-type pre-commit --hook-type pre-push --hook-type commit-msg

clean:
	rm -rf build dist site htmlcov .coverage .pytest_cache .mypy_cache .ruff_cache
	find src tests tools -type d -name __pycache__ -prune -exec rm -rf {} +
	find src tests tools -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete
