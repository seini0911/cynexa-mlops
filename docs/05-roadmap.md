# 5. Learning roadmap

Tick a box when you can explain the step without reading.

## Stage 1: understand
- [ ] Explain the five leakage traps in [concepts](01-concepts.md) with your own examples.
- [ ] Run the [walkthrough](02-walkthrough.md).
- [ ] Add `cisaExploitAdd` as an input on purpose and watch the backtest become "perfect". Remove it.
- [ ] Set `MIN_GAIN = 5` and watch the gate refuse. Put it back.

## Stage 2: improve the model
- [ ] Add one input, such as the weakness type (`weakness` is already downloaded). Keep it only if the backtest improves.
- [ ] Test on several 12-month periods instead of one.
- [ ] Check calibration: do vulnerabilities scored 1% really get exploited 1% of the time?
- [ ] Rebuild old texts from the NVD change history, which closes the last leakage risk.

## Stage 3: improve the operation
- [ ] Send alerts to e-mail or chat with Alertmanager.
- [ ] Move the scheduler to Airflow or Argo Workflows.
- [ ] Back up the registry and the prediction lists to another machine.
- [ ] Deploy to Kubernetes, with the worker as a CronJob.

## Stage 4: use it in CYNEXA
1. **Show** the rank beside each exposure, labelled as a forecast, with its reasons. It changes no score.
2. **Wait** until at least 30 daily lists have been checked, and compare them with EPSS.
3. **Only then** propose it as an input to the exploitability factor, through CYNEXA's simulate, audit and apply steps.
   The final risk score stays a transparent weighted sum.
