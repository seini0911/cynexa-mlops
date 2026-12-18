"""Backtest on months the model has not seen, then train the model to release."""

from datetime import date, timedelta
from pathlib import Path

import mlflow
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from forecast import drift
from forecast.features import FEATURES, HORIZON_DAYS, label, load, read_epss, snapshot
from forecast.sources import sync

MODEL_NAME = "exploit-forecast"
FIRST_MONTH = date(2022, 6, 1)
TEST_MONTHS = 12
CAPACITY = 300  # about 10 vulnerabilities a day for a small team, over a month
KEEP_NEGATIVES = 0.05
# skops refuses types it cannot prove safe. This one is part of scikit-learn's boosting, and the
# model files it guards come only from our own registry.
TRUSTED_TYPES = ["sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor"]


def months(until: date) -> list[date]:
    """First day of each month from FIRST_MONTH up to and including `until`."""
    out, day = [], FIRST_MONTH
    while day <= until:
        out.append(day)
        day = (day + timedelta(days=32)).replace(day=1)
    return out


def build(recipe: str):
    if recipe == "boosting":
        return HistGradientBoostingClassifier(
            max_iter=150,
            learning_rate=0.05,
            max_leaf_nodes=15,
            min_samples_leaf=50,
            l2_regularization=10,
            early_stopping=False,
            random_state=0,
        )
    if recipe == "logistic":
        return make_pipeline(
            FunctionTransformer(np.log1p), StandardScaler(), LogisticRegression(max_iter=500)
        )
    raise ValueError(f"unknown recipe {recipe}")


def matrix(rows: pd.DataFrame) -> pd.DataFrame:
    """The only way rows reach a model, in training and in daily scoring."""
    values = rows[FEATURES].astype("float64")
    # A fall in EPSS is negative, which log1p cannot take below -1; the range is -1 to 1.
    return values.assign(epss_change=values.epss_change.clip(-0.99, 1))


def fit(recipe: str, sample: pd.DataFrame):
    model = build(recipe)
    key = "logisticregression__sample_weight" if recipe == "logistic" else "sample_weight"
    return model.fit(matrix(sample), sample.y, **{key: sample.weight})


def predict(model, rows: pd.DataFrame) -> np.ndarray:
    return model.predict_proba(matrix(rows))[:, 1]


def baseline(rows: pd.DataFrame) -> np.ndarray:
    """What a careful team can do without us: sort the past year's vulnerabilities by EPSS.

    Plain EPSS is a weaker opponent, because old vulnerabilities fill the top of its list.
    """
    return np.where(rows.age_days <= 365, rows.epss, rows.epss * 1e-6)


def top(scores: np.ndarray, count: int = CAPACITY) -> np.ndarray:
    return np.argsort(-scores, kind="stable")[:count]


def sample_negatives(rows: pd.DataFrame, rng: np.random.Generator) -> pd.DataFrame:
    """Keep every exploited row and 5% of the others, weighted so that totals stay right."""
    keep = (rows.y == 1) | (rng.random(len(rows)) < KEEP_NEGATIVES)
    out = rows[keep].copy()
    out["weight"] = np.where(out.y == 1, 1.0, 1 / KEEP_NEGATIVES)
    return out


def interval(model_hits: np.ndarray, base_hits: np.ndarray) -> tuple[float, float]:
    """90% range of (model caught - baseline caught) when exploited cases are resampled."""
    if len(model_hits) == 0:
        return 0.0, 0.0
    rng = np.random.default_rng(0)
    gain = model_hits.astype(int) - base_hits.astype(int)
    totals = rng.choice(gain, (2000, len(gain))).sum(axis=1)
    return float(np.quantile(totals, 0.05)), float(np.quantile(totals, 0.95))


def train(root: Path, recipe: str = "boosting", today: date | None = None) -> str:
    today = today or date.today()
    days = months(today)
    sync(root, days)
    kev, cves = load(root)
    # A month is usable only when its 30-day answer is complete.
    closed = [d for d in days[1:] if d + timedelta(days=HORIZON_DAYS) < today]
    if len(closed) < TEST_MONTHS + 12:
        raise SystemExit("not enough history to train and test")
    test_days = closed[-TEST_MONTHS:]

    def month(day: date) -> pd.DataFrame:
        previous = days[days.index(day) - 1]
        rows = snapshot(day, kev, cves, read_epss(root, day), read_epss(root, previous))
        rows["y"] = label(rows, kev)
        return rows

    # One full month is about 300,000 rows. Handle them one at a time to keep memory low.
    rng = np.random.default_rng(0)
    samples = {d: sample_negatives(month(d), rng) for d in closed if d not in test_days}

    # Training answers must be complete before the first test day, or the test sees the future.
    cut = test_days[0] - timedelta(days=HORIZON_DAYS)
    past = pd.concat([s for d, s in samples.items() if d <= cut])
    judge = fit(recipe, past)

    model_hits, base_hits, volume, expected, recent = [], [], 0, 0.0, []
    for day in test_days:
        rows = month(day)
        samples[day] = sample_negatives(rows, rng)
        if day in test_days[-3:]:
            recent.append(rows[rows.age_days <= drift.NEW_DAYS])
        y = rows.y.to_numpy() == 1
        predicted = predict(judge, rows)
        expected += float(predicted.sum())
        for scores, hits in ((predicted, model_hits), (baseline(rows), base_hits)):
            chosen = np.zeros(len(rows), dtype=bool)
            chosen[top(scores)] = True
            hits.append(chosen[y])
        volume += int(y.sum())
    model_hits, base_hits = np.concatenate(model_hits), np.concatenate(base_hits)
    low, high = interval(model_hits, base_hits)

    # The released model also learns from the test months. It cannot be backtested itself, so
    # compare its list with the tested model's: a broken refit would give a different one.
    final = fit(recipe, pd.concat(samples.values()))
    unseen = month(days[-1])
    a = set(top(predict(final, unseen)))
    b = set(top(predict(judge, unseen)))

    metrics = {
        "exploited": volume,
        "expected": round(expected, 1),  # compare with "exploited": are percentages right?
        "caught": int(model_hits.sum()),
        "baseline_caught": int(base_hits.sum()),
        "gain_low": low,
        "gain_high": high,
        "refit_overlap": len(a & b) / CAPACITY,
    }
    metadata = {
        "recipe": recipe,
        "trained_through": str(closed[-1]),
        "test_from": str(test_days[0]),
        "features": FEATURES,
        "reference": drift.reference(pd.concat(recent)),
        "typical": {n: float(unseen[n].astype(float).median()) for n in FEATURES},
        "backtest": metrics,
    }

    setup(root)
    with mlflow.start_run(run_name=f"{recipe}-{closed[-1]}") as run:
        mlflow.log_params(
            {"recipe": recipe, "trained_through": closed[-1], "test_months": TEST_MONTHS}
        )
        mlflow.log_metrics(metrics)
        version = register(final, metadata)
    mlflow.MlflowClient().set_registered_model_alias(MODEL_NAME, "challenger", version)
    print(f"v{version} ({recipe}), run {run.info.run_id}")
    print(f"backtest {test_days[0]} to {test_days[-1]}, top {CAPACITY} each month:")
    print(f"  later exploited {volume}; caught {metrics['caught']}, EPSS list {base_hits.sum()}")
    print(f"  the percentages add up to {expected:.0f}")
    print(f"  gain between {low:+.0f} and {high:+.0f} (90% range)")
    return version


def register(model, metadata: dict) -> str:
    info = mlflow.sklearn.log_model(
        model,
        name="model",
        serialization_format="skops",
        skops_trusted_types=TRUSTED_TYPES,
        metadata=metadata,
        registered_model_name=MODEL_NAME,
        pip_requirements=["scikit-learn", "skops", "pandas"],
    )
    return str(info.registered_model_version)


def setup(root: Path) -> None:
    store = (root / "mlflow").resolve()
    store.mkdir(parents=True, exist_ok=True)
    mlflow.set_tracking_uri(f"sqlite:///{(store / 'mlflow.db').as_posix()}")
    if mlflow.get_experiment_by_name(MODEL_NAME) is None:
        mlflow.create_experiment(MODEL_NAME, artifact_location=(store / "artifacts").as_uri())
    mlflow.set_experiment(MODEL_NAME)
