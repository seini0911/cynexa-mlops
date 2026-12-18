# CYNEXA exploit forecast

Which known vulnerabilities will attackers start using in the next 30 days? This service ranks more than 300,000 of
them every day, using public data only, and checks its own predictions a month later.

It is the MLOps companion of CYNEXA, a cyber exposure management platform. CYNEXA's own code is private and is not
needed here.

**Live:** https://digit--all.com:10444/docs, for example
[the top 10](https://digit--all.com:10444/v1/top?limit=10)

```
CISA KEV ─┐                                        ┌─ refused: the old model stays
EPSS ─────┼─► monthly snapshots ─► train ─► gate ──┤
NVD ──────┘          ▲                             └─ passed: registry ─► daily scores ─► API
                     │                                                        │
                     └──── retrain every 30 days ◄── alerts ◄── lists checked after 30 days
```

## Result
Tested on 12 months the model never saw. Looking at 300 vulnerabilities a month:

| List | Caught, of 145 later exploited |
|---|---|
| **This model** | **33** |
| EPSS, limited to the past year | 18 |
| Simpler model (logistic regression) | 13, so the gate refused it |

The gain is between 8 and 22 with 90% confidence. The model still misses most exploited vulnerabilities, and those
attacked before they are published cannot be predicted at all. Limits: [model card](docs/model-card.md).

## What it shows
| Skill | Where |
|---|---|
| Training without seeing the future | [`features.py`](src/forecast/features.py), [tests](tests/test_features.py) |
| Quality gate, registry, rollback | [`registry.py`](src/forecast/registry.py) |
| Scheduled scoring and retraining | [`worker.py`](src/forecast/worker.py) |
| Real accuracy, measured after release | `outcomes` in [`score.py`](src/forecast/score.py) |
| Monitoring, drift, tested alerts | [`monitoring/`](monitoring) |
| Safe deployment on a shared server | [`compose.yaml`](compose.yaml), [`deploy.sh`](deploy/deploy.sh) |

## Quick start
Needs [uv](https://docs.astral.sh/uv/), about 700 MB of disk and 20 minutes, mostly downloads.

```bash
uv sync --extra worker
uv run forecast train      # download, backtest, train
uv run forecast promote    # the quality gate
uv run forecast score      # rank everything
uv run uvicorn forecast.api:app
```
Open http://127.0.0.1:8000/docs.

## Guides
1. [Concepts](docs/01-concepts.md)
2. [Walkthrough](docs/02-walkthrough.md), with real output
3. [Configuration](docs/03-configuration.md)
4. [Runbook](docs/04-runbook.md)
5. [Learning roadmap](docs/05-roadmap.md)

## Sources
[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
[EPSS](https://www.first.org/epss/) by FIRST, and [NVD](https://nvd.nist.gov/). This project uses NVD data but is not
endorsed or certified by the NVD, CISA or FIRST.
