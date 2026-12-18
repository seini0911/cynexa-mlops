"""Population Stability Index (PSI): how far today's inputs are from the training inputs.

Rule of thumb: below 0.1 stable, 0.1 to 0.25 watch, above 0.25 investigate.
"""

import numpy as np
import pandas as pd

from forecast.features import FEATURES

NEW_DAYS = (
    90  # compare recent publications only; the full archive moves too slowly to show a change
)


def _shares(values: pd.Series, edges: list[float]) -> np.ndarray:
    index = np.searchsorted(np.asarray(edges), values.to_numpy(dtype=float), side="left")
    return np.bincount(index, minlength=len(edges) + 1) / len(values)


def reference(rows: pd.DataFrame) -> dict:
    """Summary stored with the model. `rows` must be complete snapshots, not a sample."""
    rows = rows[rows.age_days <= NEW_DAYS]
    out = {}
    for name in FEATURES:
        edges = np.unique(np.quantile(rows[name].astype(float), [0.2, 0.4, 0.6, 0.8])).tolist()
        out[name] = {"edges": edges, "shares": _shares(rows[name], edges).tolist()}
    return out


def psi(ref: dict, rows: pd.DataFrame) -> dict[str, float]:
    rows = rows[rows.age_days <= NEW_DAYS]
    out = {}
    for name, part in ref.items():
        expected = np.clip(part["shares"], 1e-4, None)
        actual = np.clip(_shares(rows[name], part["edges"]), 1e-4, None)
        out[name] = float(np.sum((actual - expected) * np.log(actual / expected)))
    return out
