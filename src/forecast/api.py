"""Read-only API over the latest published scores. It holds no model and no secrets."""

import json
import os
import threading
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Annotated

import pandas as pd
from fastapi import FastAPI, HTTPException, Query, Request, Response
from prometheus_client import CollectorRegistry, Counter, Gauge, generate_latest
from pydantic import BaseModel

FILES = Path(os.environ.get("FORECAST_SERVING", "data/serving"))
REQUESTS = Counter("forecast_requests_total", "HTTP requests", ["path", "status"])


class Score(BaseModel):
    cve: str
    probability: float
    rank: int
    epss: float
    published: date
    reasons: list[str]


class Scores(BaseModel):
    day: date
    model_version: str
    scores: list[Score]
    not_scored: list[str]


class Store:
    """Keeps the current files in memory and reloads them when the daily job replaces them."""

    def __init__(self) -> None:
        self.lock, self.stamp = threading.Lock(), None
        self.frame, self.status = None, None

    def current(self) -> tuple[pd.DataFrame, dict]:
        status_file = FILES / "status.json"
        if not status_file.exists():
            raise HTTPException(503, "no scores published yet")
        stamp = status_file.stat().st_mtime_ns
        with self.lock:
            if stamp != self.stamp:
                frame = pd.read_parquet(FILES / "scores.parquet").set_index("cve")
                self.status = json.loads(status_file.read_text(encoding="utf-8"))
                self.frame, self.stamp = frame, stamp
            return self.frame, self.status


store = Store()
app = FastAPI(
    title="CYNEXA exploit forecast",
    description="How likely is a known vulnerability to enter CISA's list of exploited "
    "vulnerabilities (KEV) in the next 30 days? Built from public data only. One input for "
    "prioritisation, not a risk score. Trust the rank more than the percentage, and never read a "
    "low value as safe.",
)


@app.middleware("http")
async def count(request: Request, call_next):
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        route = request.scope.get("route")
        REQUESTS.labels(getattr(route, "path", "unmatched"), status).inc()


def to_scores(frame: pd.DataFrame) -> list[Score]:
    return [
        Score(
            cve=row.Index,
            probability=float(f"{row.probability:.3g}"),
            rank=row.rank,
            epss=row.epss,
            published=row.published.date(),
            reasons=[r for r in row.reasons.split("; ") if r],
        )
        for row in frame.itertuples()
    ]


def answer(frame: pd.DataFrame, status: dict, missing: list[str]) -> Scores:
    return Scores(
        day=status["day"],
        model_version=status["model"]["version"],
        scores=to_scores(frame),
        not_scored=missing,
    )


CveId = Annotated[str, Query(pattern=r"^CVE-\d{4}-\d{4,10}$")]


@app.get("/v1/scores")
def scores(cve: Annotated[list[CveId], Query(min_length=1, max_length=100)]) -> Scores:
    """Scores for up to 100 vulnerabilities.

    `not_scored` means already in KEV, published before 2018, rejected, or unknown. It never
    means low risk.
    """
    frame, status = store.current()
    wanted = list(dict.fromkeys(cve))
    found = [c for c in wanted if c in frame.index]
    return answer(frame.loc[found], status, [c for c in wanted if c not in frame.index])


@app.get("/v1/top")
def top(limit: Annotated[int, Query(ge=1, le=300)] = 50) -> Scores:
    """The vulnerabilities most likely to be exploited next."""
    frame, status = store.current()
    return answer(frame.head(limit), status, [])


@app.get("/v1/status")
def status() -> dict:
    """What is being served: data dates, model, backtest, drift and checked predictions."""
    return store.current()[1]


@app.get("/healthz")
def healthz() -> dict:
    """The process is up. Old or missing scores raise an alert instead of a restart."""
    return {"status": "ok"}


@app.get("/metrics")
def metrics() -> Response:
    registry = CollectorRegistry()

    def gauge(name: str, text: str, value: float, **labels) -> None:
        if name not in made:
            made[name] = Gauge(f"forecast_{name}", text, list(labels), registry=registry)
        (made[name].labels(**labels) if labels else made[name]).set(value)

    made: dict[str, Gauge] = {}
    now = datetime.now(UTC)
    try:
        _, s = store.current()
    except HTTPException:
        gauge("ready", "1 when scores are published", 0)
    else:
        gauge("ready", "1 when scores are published", 1)
        day = datetime.fromisoformat(s["day"]).replace(tzinfo=UTC)
        gauge("data_age_seconds", "Age of the scored day", (now - day).total_seconds())
        newest = datetime.fromisoformat(s["kev_newest"]).replace(tzinfo=UTC)
        gauge("kev_age_seconds", "Age of the newest KEV entry", (now - newest).total_seconds())
        through = datetime.fromisoformat(s["model"]["trained_through"]).replace(tzinfo=UTC)
        gauge("model_age_seconds", "Age of the training data", (now - through).total_seconds())
        gauge("scored", "Vulnerabilities scored", s["count"])
        gauge("expected_exploited", "Sum of all probabilities", s["expected_exploited"])
        gauge(
            "model_info",
            "Model and EPSS version in use",
            1,
            version=s["model"]["version"],
            recipe=s["model"]["recipe"],
            epss_version=s["epss_version"],
        )
        test = s["model"]["backtest"]
        gauge("backtest_caught", "Caught in the backtest", test["caught"], source="model")
        gauge("backtest_caught", "", test["baseline_caught"], source="epss")
        for name, value in s["drift"].items():
            gauge("input_psi", "Drift of each input", value, feature=name)
        gauge("outcomes_checked", "Past lists checked", len(s["outcomes"]))
        # Lists overlap from day to day, so show the newest complete one, not a sum.
        for last in s["outcomes"][-1:]:
            gauge("live_caught", "Newest checked list", last["caught"], source="model")
            gauge("live_caught", "", last["baseline_caught"], source="epss")

    jobs = FILES / "jobs.json"
    if jobs.exists():
        state = json.loads(jobs.read_text(encoding="utf-8"))
        for job in ("train", "score"):
            gauge(
                "job_failed", "1 when the last run failed", state.get(f"{job}_failed", 0), job=job
            )
        gauge("gate_passed", "Result of the last quality gate", state.get("gate_passed", 1))
    return Response(generate_latest(registry) + generate_latest(), media_type="text/plain")
