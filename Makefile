.PHONY: setup test compile publish-check verify

setup:
	python3 -m venv .venv
	. .venv/bin/activate && python -m pip install --upgrade pip
	. .venv/bin/activate && python -m pip install -e '.[dev]'

test:
	python3 -m pytest -q

compile:
	python3 -m compileall -q src scripts tests

publish-check:
	python3 scripts/publish_guard.py

verify: test compile publish-check
