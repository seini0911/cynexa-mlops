import pandas as pd

from forecast.drift import psi, reference
from forecast.features import FEATURES, describe, label, snapshot


def build(world):
    day, kev, nvd, epss, before = world
    return snapshot(day, kev, describe(nvd, kev), epss, before).set_index("cve")


def test_a_row_exists_only_for_published_and_not_yet_exploited(world):
    # 0001 is already in KEV and 0004 is published after the day.
    assert list(build(world).index) == ["CVE-2025-0002", "CVE-2025-0003"]


def test_future_kev_entries_do_not_leak_into_the_counts(world):
    row = build(world).loc["CVE-2025-0002"]
    assert row.vendor_kev_total == 1  # Acme only; Globex enters KEV nine days later
    assert row.publisher_kev_year == 1


def test_changing_the_future_does_not_change_the_row(world):
    day, kev, nvd, epss, before = world
    today = build(world)[FEATURES]
    kev.loc[1, ["cve", "added"]] = ["CVE-2025-0003", pd.Timestamp("2025-06-02")]
    nvd.loc[3, "publisher"] = "cna@other"
    pd.testing.assert_frame_equal(today, build(world)[FEATURES])


def test_inputs_are_read_from_text_and_vector(world):
    rows = build(world)
    row = rows.loc["CVE-2025-0002"]
    assert row.says_command_injection == row.says_unauthenticated == row.network == 1
    assert row.impact_c == 1 and row.age_days == 7
    assert round(row.epss_change, 2) == 0.15
    assert rows.loc["CVE-2025-0003"].has_vector == 0


def test_label_counts_only_the_next_30_days(world):
    _, kev, *_ = world
    rows = build(world).reset_index()
    assert label(rows, kev).tolist() == [1, 0]
    kev.loc[1, "added"] = pd.Timestamp("2025-07-02")  # day 31
    assert label(rows, kev).tolist() == [0, 0]


def test_psi_is_zero_for_the_same_rows_and_high_after_a_change(world, rng):
    rows = pd.DataFrame({n: rng.random(2000) for n in FEATURES}).assign(age_days=5)
    ref = reference(rows)
    assert max(psi(ref, rows).values()) < 1e-9
    assert psi(ref, rows.assign(epss=rows.epss + 0.5))["epss"] > 0.25
