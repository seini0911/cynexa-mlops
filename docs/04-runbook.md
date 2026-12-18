# 4. Runbook

Run these on the server in `/opt/cynexa-mlops`. First: `export TAG=$(cat .release)`.

## ApiDown
`docker compose ps`, then `docker compose logs --tail 100 api`. Killed for memory? Raise `mem_limit`.

## ScoresStale
The API still answers, with old data. Look at `docker compose logs --tail 100 worker`. Usual cause: a public source is
down or changed its format. Scoring retries every hour by itself.

## JobFailing
Same log. Run the job by hand to see the error: `docker compose exec worker forecast score` (or `train`).
Training retries after 24 hours.

## ModelOld
The gate keeps refusing. `docker compose logs worker | grep GATE` says why. **Do not lower the gate to make the alert
stop.** If EPSS has caught up with us, using EPSS alone is the right answer.

## InputDrift
1. Did EPSS release a new version? `/v1/status` shows `epss_version`. It happened in March 2025 and June 2026.
2. If so, retrain: `docker compose exec worker forecast train`, then `promote`, then `score`.
3. If not, compare with the source. A changed format looks like drift.

## WorseThanEpss
Checked predictions are losing to the free list.
1. Tell whoever uses the scores.
2. `docker compose exec worker forecast rollback`, then `forecast score`.
3. If the previous model is no better, stop using the scores until the cause is known.

## Roll back
| What | Command |
|---|---|
| The model | `docker compose exec worker forecast rollback`, then `forecast score` |
| The software | `git checkout <old commit> && bash deploy/deploy.sh` |
