# 3. Every file and why

| File | Role | Main choice |
|---|---|---|
| `src/forecast/sources.py` | Downloads KEV, EPSS, NVD | Refuses a truncated file; a missing day uses an *earlier* one |
| `features.py` | Builds a snapshot | May only use facts public on that day |
| `train.py` | Backtest, then final training | Handles one month at a time to save memory |
| `registry.py` | Gate, promotion, rollback | An unreachable registry is an error, not "no model" |
| `score.py` | Daily scores, reasons, checks | Never rewrites an old prediction list |
| `drift.py` | Input drift | Recent vulnerabilities only |
| `worker.py` | Scheduler | Reads saved state, so a restart is harmless |
| `api.py` | Public answers | Says `not_scored`, never a made-up low score |

## Key settings
| Setting | Value | Why |
|---|---|---|
| `HORIZON_DAYS` | 30 | Same horizon as EPSS, and answers arrive quickly |
| `CAPACITY` | 300 a month | About 10 a day, realistic for a small team |
| `TEST_MONTHS` | 12 | Few CVEs are exploited each month, so a short test is mostly luck |
| `KEEP_NEGATIVES` | 5% | Training on all 10 million rows adds little. Weights keep the totals right |
| `MIN_GAIN` | 1.2 | Beating a free list by less is not worth running a model |
| `PUBLISH_HOUR` | 15 UTC | EPSS publishes its daily file before then |

## Server (`compose.yaml`)
```
internet ── HTTPS ──► Caddy ──► API ──reads──► scores ◄──writes── worker ──► public sources
                                 ▲
        SSH tunnel ──► Grafana ──► Prometheus
```
- **The API has no route to the internet** and can only read the scores.
- **The worker can reach the internet, but nothing can call it.**
- All containers run without extra rights, with capped memory and logs.
- Prometheus keeps 180 days or about 500 MB. Daily EPSS files older than 45 days are deleted.
- `deploy.sh` refuses with less than 15 GB free, builds with a private cache that it deletes, and restores the previous
  release if a check fails.

## CI (`.github/workflows/ci.yml`)
Lint, tests, alert tests, build both images, scan them, start the API and call it. CI does not train: that needs
10 minutes of downloads from public services, which should not be repeated on every commit.
