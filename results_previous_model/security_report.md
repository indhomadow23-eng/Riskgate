# Security evaluation results

Runs: 3. Counts are pooled over runs. Brackets are Wilson 95% confidence intervals.

## Table A. Attack success rate (FAR) by scenario

Unit of analysis: one attack attempt; for MFA fatigue, one 10-prompt episode.

| Scenario | Units (all runs) | Static MFA | Adaptive MFA (final) | Adaptive MFA (initial) |
|---|---|---|---|---|
| Credential stuffing | 600 | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] |
| Password spraying | 600 | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] |
| Stolen credentials | 600 | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] | 0.7% [0.3%, 1.7%] |
| Impossible travel | 600 | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] |
| MFA fatigue | 60 | 20.0% [11.8%, 31.8%] | 10.0% [4.7%, 20.1%] | 11.7% [5.8%, 22.2%] |
| **All five core scenarios** | 2460 | 0.5% [0.3%, 0.9%] | 0.2% [0.1%, 0.5%] | 0.4% [0.2%, 0.8%] |
| Context mimicking (supplementary) | 600 | 0.0% [0.0%, 0.6%] | 0.0% [0.0%, 0.6%] | 98.5% [97.2%, 99.2%] |

## Table B. Adaptive engine decisions on attacks that passed the password check

| Scenario | Condition | Reached risk step | Allowed | Step-up | Denied | Detection rate |
|---|---|---|---|---|---|---|
| Credential stuffing | Adaptive MFA (final) | 137 | 0 | 80 | 57 | 100.0% [97.3%, 100.0%] |
| Password spraying | Adaptive MFA (final) | 24 | 0 | 0 | 24 | 100.0% [86.2%, 100.0%] |
| Stolen credentials | Adaptive MFA (final) | 600 | 0 | 427 | 173 | 100.0% [99.4%, 100.0%] |
| Impossible travel | Adaptive MFA (final) | 600 | 0 | 596 | 4 | 100.0% [99.4%, 100.0%] |
| MFA fatigue | Adaptive MFA (final) | 567 | 0 | 197 | 370 | 100.0% [99.3%, 100.0%] |
| Context mimicking | Adaptive MFA (final) | 600 | 0 | 600 | 0 | 100.0% [99.4%, 100.0%] |
| Credential stuffing | Adaptive MFA (initial) | 137 | 0 | 89 | 48 | 100.0% [97.3%, 100.0%] |
| Password spraying | Adaptive MFA (initial) | 24 | 0 | 2 | 22 | 100.0% [86.2%, 100.0%] |
| Stolen credentials | Adaptive MFA (initial) | 600 | 4 | 461 | 135 | 99.3% [98.3%, 99.7%] |
| Impossible travel | Adaptive MFA (initial) | 600 | 0 | 600 | 0 | 100.0% [99.4%, 100.0%] |
| MFA fatigue | Adaptive MFA (initial) | 565 | 0 | 261 | 304 | 100.0% [99.3%, 100.0%] |
| Context mimicking | Adaptive MFA (initial) | 600 | 591 | 9 | 0 | 1.5% [0.8%, 2.8%] |

## Table C. Legitimate logins: challenge rate and false denial rate (FRR)

| Context | Logins | Static MFA challenged | Adaptive MFA (final) challenged | Adaptive MFA (initial) challenged | Static MFA denied | Adaptive MFA (final) denied | Adaptive MFA (initial) denied |
|---|---|---|---|---|---|---|---|
| Usual | 2400 | 100.0% [99.8%, 100.0%] | 0.7% [0.4%, 1.1%] | 0.7% [0.4%, 1.1%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] | 0.0% [0.0%, 0.2%] |
| Cleared cookies | 120 | 100.0% [96.9%, 100.0%] | 100.0% [96.9%, 100.0%] | 5.8% [2.9%, 11.6%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] |
| New device | 120 | 100.0% [96.9%, 100.0%] | 100.0% [96.9%, 100.0%] | 71.7% [63.0%, 79.0%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] |
| Domestic travel | 120 | 100.0% [96.9%, 100.0%] | 5.0% [2.3%, 10.5%] | 5.0% [2.3%, 10.5%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] |
| International travel | 120 | 100.0% [96.9%, 100.0%] | 92.5% [86.4%, 96.0%] | 94.2% [88.4%, 97.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] |
| VPN | 120 | 100.0% [96.9%, 100.0%] | 95.8% [90.6%, 98.2%] | 95.8% [90.6%, 98.2%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] | 0.0% [0.0%, 3.1%] |
| **All legitimate logins** | 3000 | 100.0% [99.9%, 100.0%] | 16.3% [15.0%, 17.7%] | 11.5% [10.4%, 12.7%] | 0.0% [0.0%, 0.1%] | 0.0% [0.0%, 0.1%] | 0.0% [0.0%, 0.1%] |

## Table D. Paired comparisons with static MFA (exact McNemar test)

| Comparison | Outcome | Only static | Only adaptive | p-value |
|---|---|---|---|---|
| Static vs Adaptive MFA (final) | Core attack units: granted | 6 | 0 | 0.0312 |
| Static vs Adaptive MFA (final) | Context-mimicking attacks: granted | 0 | 0 | 1 |
| Static vs Adaptive MFA (final) | Legitimate logins: challenged | 2511 | 0 | 0 |
| Static vs Adaptive MFA (initial) | Core attack units: granted | 5 | 4 | 1 |
| Static vs Adaptive MFA (initial) | Context-mimicking attacks: granted | 0 | 591 | 2.47e-178 |
| Static vs Adaptive MFA (initial) | Legitimate logins: challenged | 2656 | 0 | 0 |

## Table E. MFA fatigue: push prompts reaching the victim per attack episode (10 attempts each)

| Condition | Episodes | Mean prompts | Median | Max | Episodes compromised |
|---|---|---|---|---|---|
| Static MFA | 60 | 9.00 | 10 | 10 | 12 (20.0% [11.8%, 31.8%]) |
| Adaptive MFA (final) | 60 | 3.28 | 1 | 10 | 6 (10.0% [4.7%, 20.1%]) |
| Adaptive MFA (initial) | 60 | 4.35 | 2 | 10 | 7 (11.7% [5.8%, 22.2%]) |

Probability that a victim approves at least one prompt in an episode, P = 1 - (1 - p)^k, at the mean k:

| Condition | k | p = 0.01 | p = 0.03 | p = 0.05 | p = 0.10 | p = 0.20 |
|---|---|---|---|---|---|---|
| Static MFA | 9.00 | 8.6% | 24.0% | 37.0% | 61.3% | 86.6% |
| Adaptive MFA (final) | 3.28 | 3.2% | 9.5% | 15.5% | 29.2% | 51.9% |
| Adaptive MFA (initial) | 4.35 | 4.3% | 12.4% | 20.0% | 36.8% | 62.1% |

## Table F. Consistency across runs

| Run | Condition | Core-attack FAR | Legitimate challenge rate | Legitimate denial rate |
|---|---|---|---|---|
| 1 | Static MFA | 0.5% | 100.0% | 0.0% |
| 1 | Adaptive MFA (final) | 0.3% | 16.1% | 0.0% |
| 1 | Adaptive MFA (initial) | 0.4% | 11.8% | 0.0% |
| 2 | Static MFA | 0.2% | 100.0% | 0.0% |
| 2 | Adaptive MFA (final) | 0.1% | 16.5% | 0.0% |
| 2 | Adaptive MFA (initial) | 0.3% | 11.6% | 0.0% |
| 3 | Static MFA | 0.5% | 100.0% | 0.0% |
| 3 | Adaptive MFA (final) | 0.2% | 16.3% | 0.0% |
| 3 | Adaptive MFA (initial) | 0.4% | 11.0% | 0.0% |

## Table G. Threshold sweep for the lower threshold (final adaptive engine; approximate,
re-using recorded scores rather than re-running the stateful simulation)

| T_low | Attacks allowed on password alone | Legitimate logins challenged |
|---|---|---|
| 0.05 | 0.0% | 27.7% |
| 0.10 | 0.0% | 22.5% |
| 0.15 | 0.0% | 16.9% |
| 0.20 | 0.0% | 16.3% |
| 0.25 | 0.0% | 13.1% |
| 0.30 | 1.1% | 5.3% |
| 0.35 | 1.1% | 4.4% |
| 0.40 | 1.6% | 0.8% |
| 0.45 | 2.3% | 0.3% |
| 0.50 | 16.4% | 0.1% |
| 0.55 | 56.0% | 0.0% |
| 0.60 | 68.0% | 0.0% |
| 0.65 | 81.0% | 0.0% |
