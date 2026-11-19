# syntax=docker/dockerfile:1
FROM python:3.12-slim
WORKDIR /srv
ENV PYTHONUNBUFFERED=1 PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10
# Exact versions that the tests ran with (requirements.lock), so the container behaves like the dev machine.
# The cache mount keeps downloaded wheels between builds, so a flaky network (campus Wi-Fi, hotspot) only costs time once.
COPY requirements.lock .
RUN --mount=type=cache,target=/root/.cache/pip pip install -r requirements.lock
COPY . .
EXPOSE 8443
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8443"]
