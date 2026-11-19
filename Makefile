PY=.venv/bin/python

# usage: make ftp-account EMAIL=you@example.com   (prints the FTP password once)
ftp-account:
	$(PY) -m app.cli ftp-account $(EMAIL)

ftp:
	$(PY) -m ftp.server

worker:
	$(PY) -m worker.main

# usage: make admin EMAIL=you@example.com   (asks for a password; for an existing user run: python -m app.cli promote EMAIL)
admin:
	$(PY) -m app.cli create-admin $(EMAIL)

.PHONY: venv dev certs worker admin ftp ftp-account test-offline test lint migrate up down logs train

venv:
	/opt/homebrew/bin/python3.12 -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -r requirements.lock

migrate:
	mkdir -p data
	$(PY) -m alembic upgrade head

CERT=certs/localhost.pem
KEY=certs/localhost-key.pem

# HTTPS on https://localhost:8443 when certs exist (make certs), otherwise plain HTTP on http://localhost:8443
dev: migrate
	@if [ -f $(CERT) ]; then echo ">> https://localhost:8443"; COOKIE_SECURE=1 $(PY) -m uvicorn app.main:app --reload --port 8443 --ssl-keyfile $(KEY) --ssl-certfile $(CERT); \
	else echo ">> http://localhost:8443  (run 'make certs' once for HTTPS)"; $(PY) -m uvicorn app.main:app --reload --port 8443; fi

certs:
	./scripts/make_certs.sh

test:
	$(PY) -m pytest -q

# no internet needed: what CI runs
test-offline:
	$(PY) -m pytest -q -m "not live" --cov=analysis --cov-fail-under=70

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
