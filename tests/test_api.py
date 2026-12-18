import json

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from forecast import api


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "FILES", tmp_path)
    monkeypatch.setattr(api, "store", api.Store())
    return TestClient(api.app)


def publish(folder, version="1", first="CVE-2025-0001"):
    pd.DataFrame(
        {
            "cve": [first, "CVE-2025-0002"],
            "probability": [0.02, 0.00001],
            "rank": [1, 2],
            "epss": [0.5, 0.01],
            "published": pd.to_datetime(["2025-05-01", "2025-05-02"]),
            "reasons": ["EPSS score; age", ""],
        }
    ).to_parquet(folder / "scores.parquet")
    status = {
        "day": "2026-01-01",
        "count": 2,
        "kev_newest": "2025-12-30",
        "epss_version": "v1",
        "expected_exploited": 3.0,
        "drift": {"epss": 0.01},
        "outcomes": [{"day": "2025-11-01", "caught": 4, "baseline_caught": 2}],
        "model": {
            "version": version,
            "recipe": "boosting",
            "trained_through": "2025-11-01",
            "backtest": {"caught": 30, "baseline_caught": 18},
        },
    }
    (folder / "status.json").write_text(json.dumps(status))


def test_before_the_first_scores(client):
    assert client.get("/healthz").status_code == 200
    assert client.get("/v1/top").status_code == 503
    assert "forecast_ready 0.0" in client.get("/metrics").text


def test_scores_and_unknown_ids(client, tmp_path):
    publish(tmp_path)
    body = client.get("/v1/scores?cve=CVE-2025-0001&cve=CVE-1999-0001").json()
    assert body["scores"][0]["reasons"] == ["EPSS score", "age"]
    assert body["not_scored"] == ["CVE-1999-0001"]  # named, never reported as a low score


def test_bad_input_is_refused(client, tmp_path):
    publish(tmp_path)
    assert client.get("/v1/scores?cve=nonsense").status_code == 422
    assert client.get("/v1/scores").status_code == 422
    assert client.get("/v1/top?limit=9999").status_code == 422


def test_new_files_are_picked_up_without_a_restart(client, tmp_path):
    import os

    publish(tmp_path)
    assert client.get("/v1/top?limit=1").json()["model_version"] == "1"
    publish(tmp_path, version="2", first="CVE-2025-0009")
    os.utime(tmp_path / "status.json", ns=(1, 1))
    body = client.get("/v1/top?limit=1").json()
    assert body["model_version"] == "2" and body["scores"][0]["cve"] == "CVE-2025-0009"


def test_metrics(client, tmp_path):
    publish(tmp_path)
    text = client.get("/metrics").text
    assert 'forecast_live_caught{source="model"} 4.0' in text
    assert 'forecast_input_psi{feature="epss"} 0.01' in text
