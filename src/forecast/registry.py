"""Decide what is live. Aliases move; versions never change."""

from pathlib import Path

import mlflow
from mlflow.exceptions import MlflowException

from forecast.train import MODEL_NAME, setup

MIN_EXPLOITED = 50  # fewer cases than this prove nothing
MIN_GAIN = 1.2  # must catch at least 20% more than the EPSS list
MIN_OVERLAP = 0.4


def version_of(alias: str) -> str | None:
    try:
        return str(mlflow.MlflowClient().get_model_version_by_alias(MODEL_NAME, alias).version)
    except MlflowException as error:
        # Only "does not exist" means None. A broken store must not look like an empty one.
        if error.error_code in ("RESOURCE_DOES_NOT_EXIST", "INVALID_PARAMETER_VALUE"):
            return None
        raise


def metadata(version: str) -> dict:
    return mlflow.models.get_model_info(f"models:/{MODEL_NAME}/{version}").metadata


def load_model(version: str):
    return mlflow.sklearn.load_model(f"models:/{MODEL_NAME}/{version}")


def check_gate(new: dict, champion: dict | None) -> list[str]:
    """Reasons to refuse. An empty list means the model may go live."""
    test, reasons = new["backtest"], []
    if test["exploited"] < MIN_EXPLOITED:
        reasons.append(f"only {test['exploited']} exploited cases in the test")
    if test["caught"] < MIN_GAIN * test["baseline_caught"] or test["caught"] == 0:
        reasons.append(
            f"caught {test['caught']}, needs {MIN_GAIN} x the EPSS list ({test['baseline_caught']})"
        )
    if test["refit_overlap"] < MIN_OVERLAP:
        reasons.append(f"released model differs from the tested one ({test['refit_overlap']:.0%})")
    # Two backtests are comparable only when they cover the same months.
    if champion and champion["test_from"] == new["test_from"]:
        if test["caught"] < champion["backtest"]["caught"]:
            reasons.append(
                f"caught {test['caught']}, champion caught {champion['backtest']['caught']}"
            )
    if champion and new["trained_through"] < champion["trained_through"]:
        reasons.append("trained on older data than the champion")
    return reasons


def promote(root: Path) -> bool:
    setup(root)
    client = mlflow.MlflowClient()
    challenger, champion = version_of("challenger"), version_of("champion")
    if challenger is None:
        raise SystemExit("no challenger: run 'forecast train' first")
    if challenger == champion:
        print(f"v{champion} is already champion")
        return True
    reasons = check_gate(metadata(challenger), metadata(champion) if champion else None)
    client.set_model_version_tag(MODEL_NAME, challenger, "gate", "refused" if reasons else "passed")
    if reasons:
        print(f"GATE REFUSED v{challenger}: " + "; ".join(reasons))
        return False
    if champion:
        client.set_registered_model_alias(MODEL_NAME, "previous", champion)
    client.set_registered_model_alias(MODEL_NAME, "champion", challenger)
    print(f"GATE PASSED: v{challenger} is champion")
    return True


def rollback(root: Path) -> None:
    setup(root)
    client = mlflow.MlflowClient()
    previous, current = version_of("previous"), version_of("champion")
    if previous is None:
        raise SystemExit("nothing to roll back to")
    client.set_registered_model_alias(MODEL_NAME, "champion", previous)
    client.set_registered_model_alias(MODEL_NAME, "previous", current)
    print(f"champion: v{current} -> v{previous}")
