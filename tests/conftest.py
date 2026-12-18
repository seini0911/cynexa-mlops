import sys
from datetime import date
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))


@pytest.fixture
def world():
    """A tiny hand-made world: one day, four vulnerabilities."""
    kev = pd.DataFrame(
        {
            "cve": ["CVE-2025-0001", "CVE-2025-0002"],
            "added": pd.to_datetime(["2025-05-20", "2025-06-10"]),
            "vendor": ["acme", "globex"],
        }
    )
    nvd = pd.DataFrame(
        [
            ("CVE-2025-0001", "2025-05-01", "psirt@acme", "", "", "Acme router flaw"),
            (
                "CVE-2025-0002",
                "2025-05-25",
                "psirt@acme",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "CWE-78",
                "Unauthenticated command injection in the Acme gateway by Globex",
            ),
            ("CVE-2025-0003", "2025-05-26", "cna@other", "", "", "Minor issue"),
            ("CVE-2025-0004", "2025-06-05", "psirt@acme", "", "", "Published later"),
        ],
        columns=["cve", "published", "publisher", "vector", "weakness", "text"],
    )
    nvd["published"] = pd.to_datetime(nvd.published)
    epss = pd.DataFrame(
        {"cve": nvd.cve, "epss": [0.9, 0.2, 0.01, 0.5], "percentile": [0.99, 0.9, 0.2, 0.95]}
    )
    before = epss.assign(epss=[0.9, 0.05, 0.01, 0.5])
    return date(2025, 6, 1), kev, nvd, epss, before


@pytest.fixture
def rng():
    return np.random.default_rng(0)
