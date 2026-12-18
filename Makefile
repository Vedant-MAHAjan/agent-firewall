PYTHON ?= python3
VENV ?= .venv/bin/python

.PHONY: test test-agentdojo reproduce export

# Library unit tests: standard library only.
test:
	PYTHONPATH=src $(PYTHON) -m unittest discover -s tests -t . -v

# Adapter, reviewer, redactor and rule-coverage tests against AgentDojo's real suites (needs the venv).
test-agentdojo:
	$(VENV) -m unittest tests.test_agentdojo_adapter -v

# Rebuild every reported table from the committed per-case outcomes, and fail if anything changed.
reproduce:
	$(PYTHON) eval/tables.py > results/tables.md
	git diff --exit-code results/tables.md && echo "reproduce: all reported tables match results/tables.md"

# Refresh results/ from the raw run logs (runs/, not committed). Only needed after new runs.
export:
	$(VENV) -m eval.export_results
