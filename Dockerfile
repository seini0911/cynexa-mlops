# Two images from one file:
#   --target api     read-only API: no model, no training tools
#   --target worker  downloads data, trains, judges and scores
FROM python:3.13-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH=/app/.venv/bin:$PATH \
    FORECAST_DATA=/data FORECAST_SERVING=/data/serving
WORKDIR /app
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
# Volumes copy this ownership when they are first created.
RUN useradd --uid 10001 --create-home app && mkdir -p /data/serving && chown -R app /data

FROM base AS build
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1
RUN pip install --no-cache-dir uv==0.14.0
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM build AS build-worker
RUN uv sync --frozen --no-dev --no-editable --extra worker

# A running container never installs anything, so pip is removed with its bundled packages.
FROM base AS runtime
RUN pip uninstall -y pip && rm -rf /usr/local/lib/python3.13/ensurepip

FROM runtime AS worker
ENV GIT_PYTHON_REFRESH=quiet MLFLOW_DISABLE_AGENT_HINT=1 MLFLOW_DISABLE_TELEMETRY=true
COPY --from=build-worker /app/.venv /app/.venv
USER 10001
CMD ["forecast", "worker"]

FROM runtime AS api
COPY --from=build /app/.venv /app/.venv
USER 10001
EXPOSE 8000
CMD ["uvicorn", "forecast.api:app", "--host", "0.0.0.0", "--port", "8000"]
