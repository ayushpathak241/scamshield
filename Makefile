PY=.venv/bin/python

.PHONY: venv dev test lint migrate up down logs

venv:
	/opt/homebrew/bin/python3.12 -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -r requirements.txt

migrate:
	mkdir -p data
	$(PY) -m alembic upgrade head

dev: migrate
	$(PY) -m uvicorn app.main:app --reload --port 8443

test:
	$(PY) -m pytest -q

lint:
	$(PY) -m ruff check .

up:
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f
