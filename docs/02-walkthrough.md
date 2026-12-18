# 2. Walkthrough

Every output below is real, from the first run on 18 December 2026. Yours will differ a little, because the sources
change every day.

## 1. Install and test
```bash
uv sync --extra worker
uv run pytest
```
Read `tests/test_features.py` first. `test_changing_the_future_does_not_change_the_row` is the most important test
here: it edits later events and proves that the row stays the same.

## 2. Train a simple model and watch it fail
```bash
uv run forecast train --recipe logistic
uv run forecast promote
```
```
backtest 2025-12-01 to 2026-11-01, top 300 each month:
  later exploited 145; caught 13, EPSS list 18
  gain between -11 and +1 (90% range)
GATE REFUSED v1: caught 13, needs 1.2 x the EPSS list (18)
```
The first run downloads about 60 files. The model works, but a free list is better, so it never goes live.

## 3. Train a better one
```bash
uv run forecast train
uv run forecast promote
```
```
  later exploited 145; caught 33, EPSS list 18
  gain between +8 and +22 (90% range)
GATE PASSED: v2 is champion
```
**Why does boosting win?** It can learn combinations, such as "recent *and* from a vendor that is often attacked".
Logistic regression can only add effects together.

## 4. Score everything
```bash
uv run forecast score
```
```
scored 325579 vulnerabilities for 2026-12-18 with v2
```
This also writes `data/lists/2026-12-18.parquet`: the model's top 300 and the EPSS top 300. It is never rewritten.
After 30 days the job compares both with KEV.

## 5. Ask the API
```bash
uv run uvicorn forecast.api:app
curl "http://127.0.0.1:8000/v1/top?limit=5"
curl "http://127.0.0.1:8000/v1/scores?cve=CVE-2024-3400"
curl "http://127.0.0.1:8000/v1/status"
```
`CVE-2024-3400` comes back under `not_scored`, because it is already in KEV. The API never invents a low score for
something it did not score.

## 6. Let it run by itself
```bash
uv run forecast worker
```
It reads `data/serving/jobs.json`, works out which job is due, runs it, and waits. Stop it and start it again: it
does not repeat finished work.

## 7. Roll back
```bash
uv run forecast rollback
uv run forecast score
```
This needs an earlier champion, so it works from the second promotion on.

## 8. See the registry
```bash
uv run mlflow ui --backend-store-uri sqlite:///data/mlflow/mlflow.db
```
Both versions are there, with their numbers and the gate's decision.
