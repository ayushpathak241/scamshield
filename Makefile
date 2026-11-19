PY=.venv/bin/python

# usage: make ftp-account EMAIL=you@example.com   (prints the FTP password once)
ftp-account:
	$(PY) -m app.cli ftp-account $(EMAIL)

ftp:
	$(PY) -m ftp.server

.PHONY: venv dev worker admin ftp ftp-account test lint migrate up down logs train

venv:
	/opt/homebrew/bin/python3.12 -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -r requirements.txt

migrate:
	mkdir -p data
	$(PY) -m alembic upgrade head

dev: migrate
	$(PY) -m uvicorn app.main:app --reload --port 8443

worker:
	$(PY) -m worker.main

# usage: make admin EMAIL=you@example.com   (asks for the password)
admin:
	$(PY) -m app.cli create-admin $(EMAIL)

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

train:
	$(PY) -m ml.train_email
	$(PY) -m ml.train_url
	$(PY) -m ml.make_report
