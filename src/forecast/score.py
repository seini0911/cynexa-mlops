"""Daily job: score every vulnerability, publish the result, and check old predictions."""

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import numpy as np
import pandas as pd

from forecast import drift, registry
from forecast.features import FEATURES, HORIZON_DAYS, PHRASES, load, read_epss, snapshot
from forecast.sources import EPSS_URL, fetch, parse_epss, sync, write
from forecast.train import CAPACITY, baseline, predict, setup, top

KEEP_EPSS_DAYS = 45

# Each reason replaces a group of inputs with typical values and measures how the score moves.
REASONS = {
    "publisher's products are often exploited": ["publisher_kev_year", "publisher_kev_rate"],
    "vendor already in KEV": ["vendor_kev_year", "vendor_kev_total"],
    "EPSS score": ["epss", "percentile", "epss_change"],
    "recently published": ["age_days"],
    "severity and access needed": [
        "has_vector",
        "network",
        "no_privileges",
        "no_interaction",
        "low_complexity",
        "impact_c",
        "impact_i",
        "impact_a",
    ],
    "type of flaw": list(PHRASES),
}


def newest_epss(root: Path, today: date) -> date:
    """The newest published day. Today's file appears during the afternoon (UTC)."""
    for back in range(4):
        day = today - timedelta(days=back)
        path = root / "epss" / f"{day}.parquet"
        if path.exists():
            return day
        try:
            write(parse_epss(fetch(EPSS_URL.format(day=day))), path)
            return day
        except httpx.HTTPStatusError as error:
            if error.response.status_code not in (403, 404):
                raise
    raise RuntimeError("no EPSS file in the last 4 days")


def log_odds(p: np.ndarray) -> np.ndarray:
    p = np.clip(p, 1e-9, 1 - 1e-9)
    return np.log(p / (1 - p))


def explain(model, rows: pd.DataFrame, scores: np.ndarray, typical: dict) -> list[str]:
    """Up to three reasons that raise each score, strongest first."""
    effects = {}
    for reason, names in REASONS.items():
        changed = rows.assign(**{n: typical[n] for n in names})
        effects[reason] = log_odds(scores) - log_odds(predict(model, changed))
    table = pd.DataFrame(effects)
    order = np.argsort(-table.to_numpy(), axis=1)[:, :3]
    names = np.array(table.columns)
    values = np.take_along_axis(table.to_numpy(), order, axis=1)
    return [
        "; ".join(names[i] for i, v in zip(o, vs, strict=True) if v > 0.1)
        for o, vs in zip(order, values, strict=True)
    ]


def outcomes(root: Path, kev: pd.DataFrame, today: date) -> list[dict]:
    """Compare lists published at least 30 days ago with what was really exploited since.

    This is the only measurement with no hindsight at all: the lists were written beforehand.
    """
    out = []
    for path in sorted((root / "lists").glob("*.parquet")):
        day = date.fromisoformat(path.stem)
        if day + timedelta(days=HORIZON_DAYS) >= today:
            continue
        start = pd.Timestamp(day)
        hit = kev[(kev.added > start) & (kev.added <= start + pd.Timedelta(days=HORIZON_DAYS))].cve
        saved = pd.read_parquet(path)
        out.append(
            {
                "day": str(day),
                "caught": int(saved[saved.source == "model"].cve.isin(hit).sum()),
                "baseline_caught": int(saved[saved.source == "epss"].cve.isin(hit).sum()),
            }
        )
    return out


def prune(root: Path, today: date) -> None:
    """Keep the monthly EPSS files for training and only recent daily ones."""
    for path in (root / "epss").glob("*.parquet"):
        day = date.fromisoformat(path.stem)
        if day.day != 1 and (today - day).days > KEEP_EPSS_DAYS:
            path.unlink()


def score(root: Path, today: date | None = None) -> None:
    today = today or datetime.now(UTC).date()
    setup(root)
    version = registry.version_of("champion")
    if version is None:
        raise SystemExit("no champion: train and promote first")
    meta, model = registry.metadata(version), registry.load_model(version)
    if meta["features"] != FEATURES:
        raise SystemExit("this code builds other inputs than the champion was trained on")

    day = newest_epss(root, today)
    # Training measures the EPSS change over one month, so scoring must do the same.
    before = day - timedelta(days=30)
    sync(root, [before])
    kev, cves = load(root)
    rows = snapshot(day, kev, cves, read_epss(root, day), read_epss(root, before))
    if len(rows) < 200_000:
        raise RuntimeError(f"only {len(rows)} vulnerabilities: a source is incomplete")

    scores = predict(model, rows)
    published = pd.DataFrame(
        {
            "cve": rows.cve,
            "probability": scores,
            "rank": pd.Series(-scores).rank(method="first").astype(int),
            "epss": rows.epss,
            "published": rows.published,
            "reasons": explain(model, rows, scores, meta["typical"]),
        }
    ).sort_values("rank")

    lists = root / "lists" / f"{day}.parquet"
    if not lists.exists():  # never rewrite a prediction after the fact
        chosen = {"model": top(scores), "epss": top(baseline(rows))}
        write(
            pd.concat(
                pd.DataFrame({"cve": rows.cve.iloc[i].to_numpy(), "source": s, "model": version})
                for s, i in chosen.items()
            ),
            lists,
        )

    status = {
        "day": str(day),
        "scored_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "count": len(rows),
        "expected_exploited": round(float(scores.sum()), 1),
        "model": {
            "version": version,
            **{k: meta[k] for k in ("recipe", "trained_through", "test_from", "backtest")},
        },
        "epss_version": str(read_epss(root, day).version.iloc[0]),
        "kev_newest": str(kev.added.max().date()),
        "drift": drift.psi(meta["reference"], rows),
        "outcomes": outcomes(root, kev, today)[-60:],
        "capacity": CAPACITY,
    }
    write(published, root / "serving" / "scores.parquet")
    target = root / "serving" / "status.json"
    target.with_suffix(".partial").write_text(json.dumps(status), encoding="utf-8")
    target.with_suffix(".partial").replace(target)
    prune(root, today)
    print(f"scored {len(rows)} vulnerabilities for {day} with v{version}")
