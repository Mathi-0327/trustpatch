.PHONY: dev test lint self-scan audit e2e

PYTHON ?= backend/.venv/Scripts/python
ifeq (,$(wildcard $(PYTHON)))
PYTHON = python3
endif

dev:
	(cd backend && uvicorn app.main:app --reload --port 8000) & (cd frontend && npm run dev)

test:
	cd backend && pytest -q --cov=app --cov-fail-under=70
	cd frontend && npx vitest run

lint:
	cd backend && ruff check . && mypy app
	cd frontend && npm run lint && npx tsc --noEmit

self-scan:
	bandit -r backend/app -ll -q
	semgrep --config rules/ --metrics=off --disable-version-check backend/app

audit:
	cd backend && pip-audit -r requirements.txt
	cd frontend && npm audit --audit-level=high

e2e:
	cd frontend && npx playwright test
