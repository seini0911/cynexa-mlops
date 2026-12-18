# Model card

| | |
|---|---|
| **Predicts** | Will this CVE enter CISA KEV in the next 30 days? |
| **For** | Ordering the work of a vulnerability team, next to EPSS, CVSS and local knowledge |
| **Not for** | Declaring a vulnerability safe, or replacing an asset's own risk assessment |
| **Model** | Gradient boosting (scikit-learn), 28 inputs |
| **Training** | Monthly snapshots since July 2022: every exploited case, plus 5% of the others, weighted |
| **Scored** | CVEs published since 2018 that are not yet in KEV |

## Backtest of the first release
Trained on snapshots up to November 2025. Tested on December 2025 to November 2026, top 300 each month, 145 later
exploited.

| | Caught |
|---|---|
| Model | 33 (23%) |
| EPSS, past year only | 18 (12%) |
| EPSS, everything | 1 |

90% range of the gain over the EPSS list: +8 to +22.

## Is the result real?
| Check | Caught in top 300 |
|---|---|
| Training cases resampled at random, 3 times | 34, 17, 28 |
| Without publisher text and CVSS, the inputs that could leak | 24 |
| Without EPSS | 16 |

These came from an earlier run of the same method, where the full model caught 31. The result moves a lot with the
training cases because there are few exploited ones: 323 in that training set. **Expect a gain over EPSS, not exactly
this number.** The recipe was also compared on these same 12 months, so the live results count for more.

## Known limits
- **It misses most.** 77% of later exploited CVEs were outside the top 300.
- **It cannot see zero-days.** More than half of KEV entries were new or not yet public at the start of the month.
- **KEV is not the whole truth.** It reflects what CISA sees and what matters to US agencies. Products common in Africa
  but rare there may be missing.
- **Percentages run high.** In the backtest they added up to 249 exploited CVEs, and 145 were real: 1.7 times
  too high. Use the rank.
- **Famous vendors rank higher** because their history is an input. A small vendor's flaw can be underrated.
- **Publisher text is today's version**, not always the one of the snapshot day.
