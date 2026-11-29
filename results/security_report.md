# Security evaluation results

Runs: 3. Counts are pooled over runs. Brackets are Wilson 95% confidence intervals.

## Table A. Attack success rate (FAR) by scenario

Unit of analysis: one attack attempt; for MFA fatigue, one 10-prompt episode.

| Scenario | Units (all runs) | Static MFA | Adaptive MFA (final) | Adaptive MFA (lenient device rule) | Adaptive MFA (new device needs code) |
|---|---|---|---|---|---|
| Credential stuffing | 600 | 0.0% [0.0%, 0.6%] | 0.2% [0.0%, 0.9%] | 0.2% [0.0%, 0.9%] | 0.0% [0.0%, 0.6%] |
| Password spraying | 600 | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] |
| Stolen credentials | 600 | 0.0% [0.0%, 0.6%] | 0.3% [0.1%, 1.2%] | 1.2% [0.6%, 2.4%] | 0.0% [0.0%, 0.6%] |
| Impossible travel | 600 | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] |
| MFA fatigue | 60 | 20.0% [11.8%, 31.8%] | 3.3% [0.9%, 11.4%] | 3.3% [0.9%, 11.4%] | 1.7% [0.3%, 8.9%] |
| **All five core scenarios** | 2460 | 0.5% [0.3%, 0.9%] | 0.2% [0.1%, 0.5%] | 0.4% [0.2%, 0.7%] | 0.0% [0.0%, 0.2%] |
| Context mimicking (supplementary) | 600 | 0.0% [0.0%, 0.6%] | 98.2% [96.7%, 99.0%] | 98.8% [97.6%, 99.4%] | 0.0% [0.0%, 0.6%] |

## Table B. Adaptive engine decisions on attacks that passed the password check

| Scenario | Condition | Reached risk step | Allowed | Step-up (OTP) | Strong MFA | Denied | Detection rate |
|---|---|---|---|---|---|---|---|
| Credential stuffing | Adaptive MFA (final) | 137 | 1 | 3 | 61 | 72 | 99.3% [96.0%, 99.9%] |
| Password spraying | Adaptive MFA (final) | 24 | 0 | 0 | 2 | 22 | 100.0% [86.2%, 100.0%] |
| Stolen credentials | Adaptive MFA (final) | 600 | 2 | 41 | 360 | 197 | 99.7% [98.8%, 99.9%] |
| Impossible travel | Adaptive MFA (final) | 600 | 0 | 6 | 0 | 594 | 100.0% [99.4%, 100.0%] |
| MFA fatigue | Adaptive MFA (final) | 583 | 1 | 12 | 122 | 448 | 99.8% [99.0%, 100.0%] |
| Context mimicking | Adaptive MFA (final) | 600 | 589 | 11 | 0 | 0 | 1.8% [1.0%, 3.3%] |
| Credential stuffing | Adaptive MFA (lenient device rule) | 137 | 1 | 37 | 40 | 59 | 99.3% [96.0%, 99.9%] |
| Password spraying | Adaptive MFA (lenient device rule) | 24 | 0 | 0 | 6 | 18 | 100.0% [86.2%, 100.0%] |
| Stolen credentials | Adaptive MFA (lenient device rule) | 600 | 7 | 192 | 252 | 149 | 98.8% [97.6%, 99.4%] |
| Impossible travel | Adaptive MFA (lenient device rule) | 600 | 0 | 484 | 0 | 116 | 100.0% [99.4%, 100.0%] |
| MFA fatigue | Adaptive MFA (lenient device rule) | 583 | 1 | 36 | 186 | 360 | 99.8% [99.0%, 100.0%] |
| Context mimicking | Adaptive MFA (lenient device rule) | 600 | 593 | 7 | 0 | 0 | 1.2% [0.6%, 2.4%] |
| Credential stuffing | Adaptive MFA (new device needs code) | 137 | 0 | 4 | 63 | 70 | 100.0% [97.3%, 100.0%] |
| Password spraying | Adaptive MFA (new device needs code) | 24 | 0 | 0 | 2 | 22 | 100.0% [86.2%, 100.0%] |
| Stolen credentials | Adaptive MFA (new device needs code) | 600 | 0 | 44 | 380 | 176 | 100.0% [99.4%, 100.0%] |
| Impossible travel | Adaptive MFA (new device needs code) | 600 | 0 | 6 | 0 | 594 | 100.0% [99.4%, 100.0%] |
| MFA fatigue | Adaptive MFA (new device needs code) | 592 | 0 | 22 | 124 | 446 | 100.0% [99.4%, 100.0%] |
| Context mimicking | Adaptive MFA (new device needs code) | 600 | 0 | 600 | 0 | 0 | 100.0% [99.4%, 100.0%] |

## Table C. Legitimate logins: challenge rate and false denial rate (FRR)

| Context | Logins | Static MFA challenged | Adaptive MFA (final) challenged | Adaptive MFA (lenient device rule) challenged | Adaptive MFA (new device needs code) challenged | Static MFA denied | Adaptive MFA (final) denied | Adaptive MFA (lenient device rule) denied | Adaptive MFA (new device needs code) denied |
|---|---|---|---|---|---|---|---|---|---|
| Usual | 2400 | 100.0% [99.8%, 100.0%] | 0.1% [0.0%, 0.3%] | 0.1% [0.0%, 0.3%] | 0.1% [0.0%, 0.3%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] |
| Cleared cookies | 120 | 100.0% [96.9%, 100.0%] | 12.5% [7.7%, 19.6%] | 0.8% [0.1%, 4.6%] | 100.0% [96.9%, 100.0%] | 0.0% [0.0%, 3.1%] | 0.8% [0.1%, 4.6%] | 0.0% [0.0%, 3.1%] | 0.8% [0.1%, 4.6%] |
| New device | 120 | 100.0% [96.9%, 100.0%] | 8.3% [4.6%, 14.7%] | 6.7% [3.4%, 12.6%] | 100.0% [96.9%, 100.0%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] |
| Domestic travel | 120 | 100.0% [96.9%, 100.0%] | 6.7% [3.4%, 12.6%] | 6.7% [3.4%, 12.6%] | 6.7% [3.4%, 12.6%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] |
| International travel | 120 | 100.0% [96.9%, 100.0%] | 94.2% [88.4%, 97.1%] | 94.2% [88.4%, 97.1%] | 92.5% [86.4%, 96.0%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] |
| VPN | 120 | 100.0% [96.9%, 100.0%] | 95.8% [90.6%, 98.2%] | 95.8% [90.6%, 98.2%] | 95.8% [90.6%, 98.2%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] |
| **All legitimate logins** | 3000 | 100.0% [99.9%, 100.0%] | 8.8% [7.8%, 9.8%] | 8.2% [7.3%, 9.3%] | 15.9% [14.6%, 17.2%] | 0.0% [0.0%, 0.1%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.1%] | 0.0% [0.0%, 0.2%] |

## Table D. Paired comparisons with static MFA (exact McNemar test)

| Comparison | Outcome | Only static | Only adaptive | p-value |
|---|---|---|---|---|
| Static vs Adaptive MFA (final) | Core attack units: granted | 11 | 4 | 0.118 |
| Static vs Adaptive MFA (final) | Context-mimicking attacks: granted | 0 | 589 | 9.87e-178 |
| Static vs Adaptive MFA (final) | Legitimate logins: challenged | 2737 | 0 | 0 |
| Static vs Adaptive MFA (lenient device rule) | Core attack units: granted | 11 | 9 | 0.824 |
| Static vs Adaptive MFA (lenient device rule) | Context-mimicking attacks: granted | 0 | 593 | 6.17e-179 |
| Static vs Adaptive MFA (lenient device rule) | Legitimate logins: challenged | 2753 | 0 | 0 |
| Static vs Adaptive MFA (new device needs code) | Core attack units: granted | 11 | 0 | 0.000977 |
| Static vs Adaptive MFA (new device needs code) | Context-mimicking attacks: granted | 0 | 0 | 1 |
| Static vs Adaptive MFA (new device needs code) | Legitimate logins: challenged | 2524 | 0 | 0 |

## Table E. MFA fatigue: push prompts reaching the victim per attack episode (10 attempts each)

| Condition | Episodes | Mean prompts | Median | Max | Episodes compromised |
|---|---|---|---|---|---|
| Static MFA | 60 | 9.00 | 10 | 10 | 12 (20.0% [11.8%, 31.8%]) |
| Adaptive MFA (final) | 60 | 0.20 | 0 | 10 | 2 (3.3% [0.9%, 11.4%]) |
| Adaptive MFA (lenient device rule) | 60 | 0.60 | 0 | 10 | 2 (3.3% [0.9%, 11.4%]) |
| Adaptive MFA (new device needs code) | 60 | 0.37 | 0 | 10 | 1 (1.7% [0.3%, 8.9%]) |

Probability that a victim approves at least one prompt in an episode, P = 1 - (1 - p)^k, at the mean k:

| Condition | k | p = 0.01 | p = 0.03 | p = 0.05 | p = 0.10 | p = 0.20 |
|---|---|---|---|---|---|---|
| Static MFA | 9.00 | 8.6% | 24.0% | 37.0% | 61.3% | 86.6% |
| Adaptive MFA (final) | 0.20 | 0.2% | 0.6% | 1.0% | 2.1% | 4.4% |
| Adaptive MFA (lenient device rule) | 0.60 | 0.6% | 1.8% | 3.0% | 6.1% | 12.5% |
| Adaptive MFA (new device needs code) | 0.37 | 0.4% | 1.1% | 1.9% | 3.8% | 7.9% |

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

## Table G. Threshold sweep for the lower threshold (final adaptive engine; approximate,
re-using recorded scores rather than re-running the stateful simulation)

| T_low | Attacks allowed on password alone | Legitimate logins challenged |
|---|---|---|
| 5 | 0.0% | 28.6% |
| 10 | 0.0% | 23.8% |
| 15 | 0.0% | 20.6% |
| 20 | 0.0% | 19.1% |
| 25 | 0.0% | 18.9% |
| 30 | 0.2% | 8.8% |
| 35 | 0.4% | 8.3% |
| 40 | 0.5% | 1.9% |
| 45 | 2.5% | 0.9% |
| 50 | 2.5% | 0.2% |
| 55 | 3.9% | 0.0% |
| 60 | 3.9% | 0.0% |
| 65 | 25.7% | 0.0% |
