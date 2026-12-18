"""Runs the jobs when they are due. Due is worked out from saved state, so a restart is harmless."""

import json
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

PUBLISH_HOUR = 15  # UTC; EPSS publishes its daily file before this
RETRAIN_DAYS = 30
REFUSED = 3  # exit code of "forecast promote" when the gate says no
PROOF = {"score": "serving/status.json", "train": "mlflow/mlflow.db"}
RETRY = {"score": timedelta(hours=1), "train": timedelta(hours=24)}


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def since(state: dict, key: str, now: datetime) -> timedelta:
    value = state.get(key)
    return now - datetime.fromisoformat(value) if value else timedelta.max


def due(state: dict, now: datetime) -> str | None:
    """The one job to run now, if any."""
    has_model = state.get("has_model", False)
    if not has_model or since(state, "train_ok", now) > timedelta(days=RETRAIN_DAYS):
        if since(state, "train_tried", now) > RETRY["train"]:
            return "train"
    if not has_model:
        return None  # nothing to score with yet
    slot = now.replace(hour=PUBLISH_HOUR, minute=0, second=0, microsecond=0)
    if now < slot:
        slot -= timedelta(days=1)
    last = state.get("score_ok")
    if last is None or datetime.fromisoformat(last) < slot:
        if since(state, "score_tried", now) > RETRY["score"]:
            return "score"
    return None


def call(command: str) -> int:
    # A separate process gives all its memory back when it ends.
    return subprocess.run([sys.executable, "-m", "forecast.cli", command]).returncode  # noqa: S603


def step(root: Path, now: datetime, run_job=call) -> str | None:
    path = root / "serving" / "jobs.json"
    state = read(path)
    job = due(state, now)
    if job is None:
        return None

    def save(**changes) -> None:
        state.update(changes)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.with_suffix(".partial").write_text(json.dumps(state), encoding="utf-8")
        path.with_suffix(".partial").replace(path)

    save(**{f"{job}_tried": now.isoformat()})
    proof = root / PROOF[job]
    before = proof.stat().st_mtime_ns if proof.exists() else None
    code = run_job(job)
    # An exit code can lie. The job succeeded only if it wrote its result.
    if code == 0 and (not proof.exists() or proof.stat().st_mtime_ns == before):
        print(f"{job} ended without writing {proof}", flush=True)
        code = 1
    if job == "train" and code == 0:
        code = run_job("promote")
        if code == REFUSED:
            # A correct decision, not a failure: the champion stays until the next training.
            save(gate_passed=False)
            code = 0
        elif code == 0:
            # Score again at once, so that the new model is the one being served.
            state.pop("score_ok", None)
            state.pop("score_tried", None)
            save(gate_passed=True, has_model=True)
    if code == 0:
        save(**{f"{job}_ok": now.isoformat(), f"{job}_failed": False})
    else:
        save(**{f"{job}_failed": True})
    print(f"job {job}: {'ok' if code == 0 else 'FAILED'}", flush=True)
    return job


def run(root: Path) -> None:
    while True:
        if step(root, datetime.now(UTC)) is None:
            time.sleep(300)
