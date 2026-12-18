# 1. The ideas, in plain words

## The question
About 300,000 vulnerabilities are public. Nobody can fix them all, and very few are ever attacked. Which of the
**known** ones will attackers start using in the next 30 days?

## The words
| Word | Meaning |
|---|---|
| CVE | A public vulnerability with an ID, such as CVE-2024-3400 |
| KEV | CISA's list of vulnerabilities proven to be exploited, with the date each was added. This is our **answer key** |
| EPSS | A public daily score: the chance that a CVE is exploited anywhere in 30 days. One of our inputs, and the opponent to beat |
| CVSS | How bad a vulnerability would be *if* exploited. It says little about whether it will be |
| Publisher | The organisation that published the CVE, often the vendor itself |

## One row = one vulnerability, on one day
The same CVE looks different in March and in June: it is older, its EPSS moved, its vendor may have been attacked.
So the training data is a series of monthly **snapshots**. Each one asks: "standing on this day, what did we know, and
what happened in the 30 days after?"

## Leakage: the mistake that makes a bad model look brilliant
A model leaks when training shows it something that only became known later. Here the traps are real:

| Trap | What we do |
|---|---|
| NVD analyses exploited CVEs first, so *having* an NVD score hints at the answer | Use only what the publisher wrote |
| NVD records contain the date a CVE entered KEV | Never read it |
| Vendor history counted with today's list | Count only KEV entries up to the snapshot day |
| Random train/test split mixes future and past | Train on older months, test on newer ones |
| The last training answers overlap the first test month | Leave a 30-day gap |

**One risk remains.** A publisher may edit its text or CVSS score later, and NVD's files show only the newest version.
Without those inputs the model still beat the baseline in our check (24 against 18, see the [model card](model-card.md)).
The daily lists remove the doubt completely, because they are written before the answer exists.

## A fair opponent
Sorting everything by EPSS catches almost nothing in the top 300, because old vulnerabilities fill the list. Beating
that would prove little. We compare with a better habit that costs nothing: **EPSS, limited to the past year**.

## Caught in the top 300
Accuracy is useless here: "nothing will be exploited" is right 99.99% of the time. We ask what a team cares about:
*if you can look at 300 vulnerabilities a month, how many of the ones later exploited are on your list?*

## The MLOps loop
1. **Train** every 30 days on everything known so far.
2. **Backtest** on 12 months the tested model never saw.
3. **Gate**: refuse it unless it catches 20% more than the EPSS list and no less than the live model.
4. **Register** it with a version, so it can be rolled back.
5. **Score** every day and save the list.
6. **Check** each list 30 days later against what really happened.
7. **Watch** the inputs, the jobs and those real results, and raise an alert.

## Why the API contains no model
Vulnerabilities change once a day, so scoring once a day is enough. The API only reads the result. It is small, fast,
holds no secret, and keeps answering when training breaks. This pattern is called **batch scoring**.
