import time
from datetime import UTC, datetime, timedelta

import mlflow
import numpy as np
import pandas as pd
import pytest

from forecast import registry, train
from forecast.features import FEATURES
from forecast.registry import check_gate
from forecast.worker import PROOF, call, due, read, step

NOW = datetime(2026, 1, 10, 16, tzinfo=UTC)


def meta(caught=30, base=18, exploited=145, overlap=0.7, test_from="2025-01-01", through="2025-12"):
    return {
        "test_from": test_from,
        "trained_through": through,
        "backtest": {
            "caught": caught,
            "baseline_caught": base,
            "exploited": exploited,
            "refit_overlap": overlap,
        },
    }


def test_a_good_model_passes():
    assert check_gate(meta(), None) == []


@pytest.mark.parametrize(
    ("new", "reason"),
    [
        (meta(caught=20), "EPSS list"),
        (meta(caught=0, base=0), "EPSS list"),
        (meta(exploited=10), "only 10"),
        (meta(overlap=0.1), "differs"),
        (meta(caught=29), "champion caught 30"),
        (meta(through="2025-11"), "older data"),
    ],
)
def test_the_gate_refuses(new, reason):
    assert any(reason in r for r in check_gate(new, meta()))


def test_backtests_over_different_months_are_not_compared():
    assert check_gate(meta(caught=25, test_from="2025-02-01"), meta()) == []


@pytest.mark.parametrize("recipe", ["boosting", "logistic"])
def test_every_recipe_survives_the_registry(recipe, rng, tmp_path):
    """Save and load exactly as the jobs do, then roll back."""
    rows = pd.DataFrame({n: rng.random(3000) for n in FEATURES})
    rows["y"], rows["weight"] = (rows.epss > 0.9).astype(int), 1.0
    model = train.fit(recipe, rows)
    train.setup(tmp_path)
    client = mlflow.MlflowClient()
    for expected in ("1", "2"):
        version = train.register(model, meta(caught=30 + int(expected)))
        assert version == expected
        client.set_registered_model_alias(train.MODEL_NAME, "challenger", version)
        assert registry.promote(tmp_path)

    again = registry.load_model("2")
    np.testing.assert_allclose(train.predict(model, rows), train.predict(again, rows))
    assert registry.metadata("2")["backtest"]["caught"] == 32

    registry.rollback(tmp_path)
    assert registry.version_of("champion") == "1"


def test_baseline_prefers_recent_vulnerabilities():
    rows = pd.DataFrame({"epss": [0.9, 0.1], "age_days": [2000, 10]})
    assert train.top(train.baseline(rows), 1).tolist() == [1]


def test_schedule():
    assert due({}, NOW) == "train"
    ready = {"has_model": True, "train_ok": NOW.isoformat()}
    assert due(ready, NOW) == "score"
    scored = {**ready, "score_ok": NOW.isoformat()}
    assert due(scored, NOW) is None
    assert due(scored, NOW + timedelta(hours=20)) is None  # 12:00, before today's EPSS file
    assert due(scored, NOW + timedelta(hours=24)) == "score"
    assert due(scored, NOW + timedelta(days=31)) == "train"


def fake(root, codes=None, ran=None):
    """A job runner that writes what the real jobs write."""

    def job(name):
        if ran is not None:
            ran.append(name)
        code = (codes or {}).get(name, 0)
        if code == 0 and name in PROOF:
            path = root / PROOF[name]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{time.time_ns()}")
        return code

    return job


def test_the_worker_really_starts_the_command_line(capfd):
    assert call("--help") == 0
    assert "rollback" in capfd.readouterr().out


def test_success_without_a_result_is_a_failure(tmp_path):
    assert step(tmp_path, NOW, lambda name: 0) == "train"
    state = read(tmp_path / "serving" / "jobs.json")
    assert state["train_failed"] is True and "has_model" not in state


def test_first_start_trains_then_scores(tmp_path):
    ran = []
    job = fake(tmp_path, ran=ran)
    assert [step(tmp_path, NOW, job) for _ in range(3)] == ["train", "score", None]
    assert ran == ["train", "promote", "score"]


def test_a_refused_model_is_not_a_failure_and_keeps_the_old_one(tmp_path):
    for _ in range(2):
        step(tmp_path, NOW, fake(tmp_path))
    later = NOW + timedelta(days=31)
    step(tmp_path, later, fake(tmp_path, {"promote": 3}))
    state = read(tmp_path / "serving" / "jobs.json")
    assert state["gate_passed"] is False and state["train_failed"] is False
    assert state["has_model"] and due(state, later) == "score"


def test_a_failed_job_waits_before_trying_again(tmp_path):
    for _ in range(2):
        step(tmp_path, NOW, fake(tmp_path))
    later = NOW + timedelta(days=1)
    assert step(tmp_path, later, lambda name: 1) == "score"
    assert read(tmp_path / "serving" / "jobs.json")["score_failed"] is True
    assert step(tmp_path, later + timedelta(minutes=10), fake(tmp_path)) is None
    assert step(tmp_path, later + timedelta(minutes=61), fake(tmp_path)) == "score"
