# Security evaluation results

Runs: 10. Counts are pooled over runs. Brackets are Wilson 95% confidence intervals.

## Table A. Attack success rate (FAR) by scenario

Unit of analysis: one attack attempt; for MFA fatigue, one 10-prompt episode.

| Scenario | Units (all runs) | Static MFA | Adaptive MFA (final) | Adaptive MFA (lenient device rule) | Adaptive MFA (new device needs code) |
|---|---|---|---|---|---|
| Credential stuffing | 2000 | 0.0% [0.0%, 0.2%] | 0.1% [0.0%, 0.4%] | 0.1% [0.1%, 0.4%] | 0.0% [0.0%, 0.2%] |
| Password spraying | 2000 | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] |
| Stolen credentials | 2000 | 0.0% [0.0%, 0.2%] | 0.1% [0.1%, 0.4%] | 1.2% [0.8%, 1.8%] | 0.0% [0.0%, 0.2%] |
| Impossible travel | 2000 | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] |
| MFA fatigue | 200 | 28.0% [22.2%, 34.6%] | 1.5% [0.5%, 4.3%] | 3.5% [1.7%, 7.0%] | 0.5% [0.1%, 2.8%] |
| **All five core scenarios** | 8200 | 0.7% [0.5%, 0.9%] | 0.1% [0.0%, 0.2%] | 0.4% [0.3%, 0.6%] | 0.0% [0.0%, 0.1%] |
| Context mimicking (supplementary) | 2000 | 0.0% [0.0%, 0.2%] | 98.2% [97.5%, 98.7%] | 99.0% [98.4%, 99.3%] | 0.0% [0.0%, 0.2%] |

## Table B. Adaptive engine decisions on attacks that passed the password check

| Scenario | Condition | Reached risk step | Allowed | Step-up (OTP) | Strong MFA | Denied | Detection rate |
|---|---|---|---|---|---|---|---|
| Credential stuffing | Adaptive MFA (final) | 419 | 2 | 13 | 192 | 212 | 99.5% [98.3%, 99.9%] |
| Password spraying | Adaptive MFA (final) | 80 | 0 | 0 | 9 | 71 | 100.0% [95.4%, 100.0%] |
| Stolen credentials | Adaptive MFA (final) | 2000 | 3 | 121 | 1232 | 644 | 99.9% [99.6%, 99.9%] |
| Impossible travel | Adaptive MFA (final) | 2000 | 0 | 20 | 0 | 1980 | 100.0% [99.8%, 100.0%] |
| MFA fatigue | Adaptive MFA (final) | 1974 | 2 | 27 | 453 | 1492 | 99.9% [99.6%, 100.0%] |
| Context mimicking | Adaptive MFA (final) | 2000 | 1964 | 36 | 0 | 0 | 1.8% [1.3%, 2.5%] |
| Credential stuffing | Adaptive MFA (lenient device rule) | 419 | 3 | 108 | 137 | 171 | 99.3% [97.9%, 99.8%] |
| Password spraying | Adaptive MFA (lenient device rule) | 80 | 0 | 0 | 23 | 57 | 100.0% [95.4%, 100.0%] |
| Stolen credentials | Adaptive MFA (lenient device rule) | 2000 | 25 | 617 | 870 | 488 | 98.8% [98.2%, 99.2%] |
| Impossible travel | Adaptive MFA (lenient device rule) | 2000 | 0 | 1578 | 0 | 422 | 100.0% [99.8%, 100.0%] |
| MFA fatigue | Adaptive MFA (lenient device rule) | 1939 | 2 | 101 | 628 | 1208 | 99.9% [99.6%, 100.0%] |
| Context mimicking | Adaptive MFA (lenient device rule) | 2000 | 1979 | 21 | 0 | 0 | 1.1% [0.7%, 1.6%] |
| Credential stuffing | Adaptive MFA (new device needs code) | 419 | 0 | 15 | 195 | 209 | 100.0% [99.1%, 100.0%] |
| Password spraying | Adaptive MFA (new device needs code) | 80 | 0 | 0 | 9 | 71 | 100.0% [95.4%, 100.0%] |
| Stolen credentials | Adaptive MFA (new device needs code) | 2000 | 0 | 125 | 1276 | 599 | 100.0% [99.8%, 100.0%] |
| Impossible travel | Adaptive MFA (new device needs code) | 2000 | 0 | 20 | 0 | 1980 | 100.0% [99.8%, 100.0%] |
| MFA fatigue | Adaptive MFA (new device needs code) | 1992 | 0 | 47 | 470 | 1475 | 100.0% [99.8%, 100.0%] |
| Context mimicking | Adaptive MFA (new device needs code) | 2000 | 0 | 2000 | 0 | 0 | 100.0% [99.8%, 100.0%] |

## Table C. Legitimate logins: challenge rate and false denial rate (FRR)

| Context | Logins | Static MFA challenged | Adaptive MFA (final) challenged | Adaptive MFA (lenient device rule) challenged | Adaptive MFA (new device needs code) challenged | Static MFA denied | Adaptive MFA (final) denied | Adaptive MFA (lenient device rule) denied | Adaptive MFA (new device needs code) denied |
|---|---|---|---|---|---|---|---|---|---|
| Usual | 8000 | 100.0% [100.0%, 100.0%] | 0.2% [0.1%, 0.3%] | 0.2% [0.1%, 0.3%] | 0.2% [0.1%, 0.3%] | 0.0% [0.0%, 0.0%] | 0.0% [0.0%, 0.0%] | 0.0% [0.0%, 0.0%] | 0.0% [0.0%, 0.0%] |
| Cleared cookies | 400 | 100.0% [99.0%, 100.0%] | 13.8% [10.7%, 17.5%] | 1.8% [0.9%, 3.6%] | 100.0% [99.0%, 100.0%] | 0.0% [0.0%, 1.0%] | 0.2% [0.0%, 1.4%] | 0.0% [0.0%, 1.0%] | 0.2% [0.0%, 1.4%] |
| New device | 400 | 100.0% [99.0%, 100.0%] | 9.5% [7.0%, 12.8%] | 7.5% [5.3%, 10.5%] | 100.0% [99.0%, 100.0%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] |
| Domestic travel | 400 | 100.0% [99.0%, 100.0%] | 7.5% [5.3%, 10.5%] | 7.5% [5.3%, 10.5%] | 7.2% [5.1%, 10.2%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] |
| International travel | 400 | 100.0% [99.0%, 100.0%] | 94.0% [91.2%, 95.9%] | 94.0% [91.2%, 95.9%] | 93.2% [90.4%, 95.3%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] |
| VPN | 400 | 100.0% [99.0%, 100.0%] | 95.2% [92.7%, 96.9%] | 95.2% [92.7%, 96.9%] | 95.2% [92.7%, 96.9%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] | 0.0% [0.0%, 1.0%] |
| **All legitimate logins** | 10000 | 100.0% [100.0%, 100.0%] | 8.9% [8.4%, 9.5%] | 8.4% [7.9%, 8.9%] | 16.0% [15.3%, 16.7%] | 0.0% [0.0%, 0.0%] | 0.0% [0.0%, 0.1%] | 0.0% [0.0%, 0.0%] | 0.0% [0.0%, 0.1%] |

## Table D. Paired comparisons with static MFA (exact McNemar test)

| Comparison | Outcome | Only static | Only adaptive | p-value |
|---|---|---|---|---|
| Static vs Adaptive MFA (final) | Core attack units: granted | 55 | 7 | 2.43e-10 |
| Static vs Adaptive MFA (final) | Context-mimicking attacks: granted | 0 | 1964 | 0 |
| Static vs Adaptive MFA (final) | Legitimate logins: challenged | 9107 | 0 | 0 |
| Static vs Adaptive MFA (lenient device rule) | Core attack units: granted | 51 | 30 | 0.0257 |
| Static vs Adaptive MFA (lenient device rule) | Context-mimicking attacks: granted | 0 | 1979 | 0 |
| Static vs Adaptive MFA (lenient device rule) | Legitimate logins: challenged | 9162 | 0 | 0 |
| Static vs Adaptive MFA (new device needs code) | Core attack units: granted | 55 | 0 | 5.55e-17 |
| Static vs Adaptive MFA (new device needs code) | Context-mimicking attacks: granted | 0 | 0 | 1 |
| Static vs Adaptive MFA (new device needs code) | Legitimate logins: challenged | 8404 | 0 | 0 |

## Table E. MFA fatigue: push prompts reaching the victim per attack episode (10 attempts each)

| Condition | Episodes | Mean prompts | Median | Max | Episodes compromised |
|---|---|---|---|---|---|
| Static MFA | 200 | 8.56 | 10 | 10 | 56 (28.0% [22.2%, 34.6%]) |
| Adaptive MFA (final) | 200 | 0.14 | 0 | 10 | 3 (1.5% [0.5%, 4.3%]) |
| Adaptive MFA (lenient device rule) | 200 | 0.51 | 0 | 10 | 7 (3.5% [1.7%, 7.0%]) |
| Adaptive MFA (new device needs code) | 200 | 0.23 | 0 | 10 | 1 (0.5% [0.1%, 2.8%]) |

Probability that a victim approves at least one prompt in an episode, P = 1 - (1 - p)^k, at the mean k:

| Condition | k | p = 0.01 | p = 0.03 | p = 0.05 | p = 0.10 | p = 0.20 |
|---|---|---|---|---|---|---|
| Static MFA | 8.56 | 8.2% | 23.0% | 35.6% | 59.4% | 85.2% |
| Adaptive MFA (final) | 0.14 | 0.1% | 0.4% | 0.7% | 1.4% | 3.0% |
| Adaptive MFA (lenient device rule) | 0.51 | 0.5% | 1.5% | 2.6% | 5.2% | 10.7% |
| Adaptive MFA (new device needs code) | 0.23 | 0.2% | 0.7% | 1.2% | 2.4% | 5.1% |

## Table F. Consistency across runs

| Run | Condition | Core-attack FAR | Legitimate challenge rate | Legitimate denial rate |
|---|---|---|---|---|
| 1 | Static MFA | 0.5% | 100.0% | 0.0% |
| 1 | Adaptive MFA (final) | 0.0% | 9.2% | 0.0% |
| 1 | Adaptive MFA (lenient device rule) | 0.1% | 8.2% | 0.0% |
| 1 | Adaptive MFA (new device needs code) | 0.0% | 15.7% | 0.0% |
| 2 | Static MFA | 0.2% | 100.0% | 0.0% |
| 2 | Adaptive MFA (final) | 0.4% | 8.5% | 0.1% |
| 2 | Adaptive MFA (lenient device rule) | 0.6% | 8.2% | 0.0% |
| 2 | Adaptive MFA (new device needs code) | 0.1% | 16.0% | 0.1% |
| 3 | Static MFA | 0.5% | 100.0% | 0.0% |
| 3 | Adaptive MFA (final) | 0.1% | 8.6% | 0.0% |
| 3 | Adaptive MFA (lenient device rule) | 0.3% | 8.3% | 0.0% |
| 3 | Adaptive MFA (new device needs code) | 0.0% | 15.9% | 0.0% |
| 4 | Static MFA | 1.1% | 100.0% | 0.0% |
| 4 | Adaptive MFA (final) | 0.0% | 9.1% | 0.0% |
| 4 | Adaptive MFA (lenient device rule) | 0.3% | 8.3% | 0.0% |
| 4 | Adaptive MFA (new device needs code) | 0.0% | 16.0% | 0.0% |
| 5 | Static MFA | 0.5% | 100.0% | 0.0% |
| 5 | Adaptive MFA (final) | 0.0% | 9.0% | 0.0% |
| 5 | Adaptive MFA (lenient device rule) | 0.3% | 8.8% | 0.0% |
| 5 | Adaptive MFA (new device needs code) | 0.0% | 16.1% | 0.0% |
| 6 | Static MFA | 0.5% | 100.0% | 0.0% |
| 6 | Adaptive MFA (final) | 0.1% | 9.1% | 0.0% |
| 6 | Adaptive MFA (lenient device rule) | 0.6% | 8.6% | 0.0% |
| 6 | Adaptive MFA (new device needs code) | 0.0% | 16.1% | 0.0% |
| 7 | Static MFA | 0.5% | 100.0% | 0.0% |
| 7 | Adaptive MFA (final) | 0.1% | 8.5% | 0.0% |
| 7 | Adaptive MFA (lenient device rule) | 0.5% | 8.0% | 0.0% |
| 7 | Adaptive MFA (new device needs code) | 0.0% | 15.8% | 0.0% |
| 8 | Static MFA | 0.6% | 100.0% | 0.0% |
| 8 | Adaptive MFA (final) | 0.0% | 9.3% | 0.0% |
| 8 | Adaptive MFA (lenient device rule) | 0.5% | 8.8% | 0.0% |
| 8 | Adaptive MFA (new device needs code) | 0.0% | 16.5% | 0.0% |
| 9 | Static MFA | 0.6% | 100.0% | 0.0% |
| 9 | Adaptive MFA (final) | 0.0% | 9.0% | 0.0% |
| 9 | Adaptive MFA (lenient device rule) | 0.1% | 8.2% | 0.0% |
| 9 | Adaptive MFA (new device needs code) | 0.0% | 15.6% | 0.0% |
| 10 | Static MFA | 0.6% | 100.0% | 0.0% |
| 10 | Adaptive MFA (final) | 0.1% | 9.0% | 0.0% |
| 10 | Adaptive MFA (lenient device rule) | 0.2% | 8.4% | 0.0% |
| 10 | Adaptive MFA (new device needs code) | 0.0% | 15.9% | 0.0% |

## Table G. Threshold sweep for the lower threshold (final adaptive engine; approximate,
re-using recorded scores rather than re-running the stateful simulation)

| T_low | Attacks allowed on password alone | Legitimate logins challenged |
|---|---|---|
| 5 | 0.0% | 28.5% |
| 10 | 0.0% | 23.7% |
| 15 | 0.0% | 20.7% |
| 20 | 0.0% | 18.9% |
| 25 | 0.0% | 18.8% |
| 30 | 0.1% | 8.9% |
| 35 | 0.4% | 8.3% |
| 40 | 0.5% | 2.3% |
| 45 | 2.0% | 1.0% |
| 50 | 2.0% | 0.3% |
| 55 | 3.4% | 0.0% |
| 60 | 3.5% | 0.0% |
| 65 | 25.0% | 0.0% |
