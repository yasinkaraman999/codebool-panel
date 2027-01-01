PG_URL ?= postgresql://postgres:postgres@127.0.0.1:55477/cloudpanel_control_test

.PHONY: test test-db lint check migrate-check db-up db-down help

help:
	@echo "make test          run the python suite (no database; DB tests skip)"
	@echo "make test-db       start PG 16 + MariaDB 11, migrate, run suite, stop"
	@echo "make lint          ruff/py_compile, bash -n, node --check, units, compose"
	@echo "make check         lint + test"
	@echo "make migrate-check apply migrations to a throwaway DB and assert version"
	@echo "make db-up/db-down start/stop the CI database containers only"

test:
	./scripts/run-tests.sh -rs

db-up:
	./scripts/db-up.sh

db-down:
	./scripts/db-down.sh

test-db:
	@set -e; \
	  ./scripts/db-up.sh; \
	  trap './scripts/db-down.sh' EXIT; \
	  CONTROL_TEST_DATABASE_URL='$(PG_URL)' ./scripts/migrate-check.sh; \
	  CONTROL_TEST_DATABASE_URL='$(PG_URL)' ./scripts/run-tests.sh -rs

lint:
	./scripts/lint.sh

check: lint test

migrate-check:
	CONTROL_TEST_DATABASE_URL='$(PG_URL)' ./scripts/migrate-check.sh
