PYTHON ?= python
PYTEST ?= $(PYTHON) -m pytest
RUFF ?= ruff

.PHONY: install lint format test test-unit test-integration test-e2e bootstrap demo demo-down monitoring-up monitoring-down docker-config ansible-syntax clean

install:
	$(PYTHON) -m pip install -e ".[dev]"

lint:
	$(RUFF) check .

format:
	$(RUFF) format .

test:
	$(PYTEST)

test-unit:
	$(PYTEST) tests/unit

test-integration:
	$(PYTEST) tests/integration

test-e2e:
	PEPPERTRAP_E2E=1 $(PYTEST) -m e2e

bootstrap:
	$(PYTHON) scripts/bootstrap_demo.py

demo: bootstrap
	docker compose up -d --build --wait --wait-timeout 180
	docker compose --profile demo run --rm demo

demo-down:
	docker compose down -v

monitoring-up: bootstrap
	docker compose --profile monitoring up -d --wait --wait-timeout 240

monitoring-down:
	docker compose --profile monitoring down

docker-config: bootstrap
	docker compose config --quiet

ansible-syntax:
	cd deploy/ansible && ansible-playbook --syntax-check deploy.yml rollback.yml backup.yml restore.yml firewall.yml

clean:
	$(PYTHON) -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in ['.pytest_cache', '.ruff_cache', 'htmlcov', 'build', 'dist']]"

clean-demo:
	rm -rf .env certs data logs backups
