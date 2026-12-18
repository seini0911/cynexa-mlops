import gzip
import json
from datetime import date

import httpx
import pytest

from forecast import sources


def test_only_the_publishers_own_words_are_kept():
    cve = {
        "id": "CVE-2025-0001",
        "published": "2025-05-01T10:00:00.000",
        "sourceIdentifier": "psirt@acme",
        "cisaExploitAdd": "2025-05-20",
        "descriptions": [{"lang": "en", "value": "A flaw"}],
        "metrics": {
            "cvssMetricV31": [
                {"source": "nvd@nist.gov", "cvssData": {"vectorString": "CVSS:3.1/AV:N"}}
            ]
        },
        "weaknesses": [
            {"source": "nvd@nist.gov", "description": [{"lang": "en", "value": "CWE-78"}]}
        ],
    }
    raw = gzip.compress(json.dumps({"vulnerabilities": [{"cve": cve}]}).encode())
    row = sources.parse_nvd(raw).iloc[0]
    assert row.vector == "" and row.weakness == ""
    assert "cisaExploitAdd" not in row.index


def test_a_truncated_download_is_refused():
    with pytest.raises(ValueError, match="KEV"):
        sources.parse_kev(b'{"vulnerabilities": []}')
    with pytest.raises(ValueError, match="EPSS"):
        sources.parse_epss(gzip.compress(b"cve,epss,percentile\nCVE-2025-0001,0.5,0.9\n"))


def test_a_missing_epss_day_uses_an_earlier_day_never_a_later_one(monkeypatch):
    asked = []

    def fake(url):
        asked.append(url[-17:-7])
        if len(asked) < 3:
            request = httpx.Request("GET", url)
            raise httpx.HTTPStatusError("", request=request, response=httpx.Response(403))
        return b"file"

    monkeypatch.setattr(sources, "fetch", fake)
    assert sources.fetch_epss(date(2024, 12, 1)) == b"file"
    assert asked == ["2024-12-01", "2024-11-30", "2024-11-29"]
