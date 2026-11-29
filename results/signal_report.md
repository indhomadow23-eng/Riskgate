# Signal analysis (final adaptive engine, attempts with a correct password)

Legitimate logins: 3000; core attack attempts reaching the risk step: 1944.

| Signal | Weight | Mean score, legitimate | Mean score, attacks | Share of attacks with score > 0 | AUC (signal alone) |
|---|---|---|---|---|---|
| IP address (reputation / unfamiliar network) | 15 pts | 0.118 | 0.990 | 99.3% | 0.937 |
| Geolocation / impossible travel | 25 pts | 0.080 | 0.864 | 96.9% | 0.953 |
| Device | 25 pts | 0.080 | 1.000 | 100.0% | 0.960 |
| Time of access | 10 pts | 0.048 | 0.306 | 30.6% | 0.629 |
| Failed logins | 25 pts | 0.020 | 0.262 | 31.1% | 0.633 |
| **Combined score R (0-100)** | | 6.8 | 71.0 | | 0.999 |

## Mean signal scores by scenario

| Scenario | n | IP address (reputation / unfamiliar network) | Geolocation / impossible travel | Device | Time of access | Failed logins | Mean R |
|---|---|---|---|---|---|---|---|
| cleared_cookies | 120 | 0.00 | 0.01 | 1.00 | 0.06 | 0.02 | 26.3 |
| context_mimicking | 600 | 0.00 | 0.01 | 1.00 | 0.01 | 0.00 | 25.3 |
| credential_stuffing | 137 | 0.99 | 0.82 | 1.00 | 0.39 | 0.08 | 66.3 |
| domestic_travel | 120 | 0.92 | 0.27 | 0.00 | 0.08 | 0.01 | 21.6 |
| impossible_travel | 600 | 0.99 | 1.00 | 1.00 | 0.16 | 0.01 | 66.8 |
| international_travel | 120 | 0.98 | 0.76 | 0.00 | 0.13 | 0.01 | 35.4 |
| mfa_fatigue | 583 | 0.99 | 0.82 | 1.00 | 0.36 | 0.80 | 83.9 |
| new_device | 120 | 0.00 | 0.01 | 1.00 | 0.04 | 0.01 | 25.9 |
| password_spraying | 24 | 0.98 | 0.78 | 1.00 | 0.62 | 0.95 | 89.3 |
| stolen_credentials | 600 | 0.99 | 0.78 | 1.00 | 0.37 | 0.00 | 63.2 |
| usual | 2400 | 0.00 | 0.01 | 0.00 | 0.04 | 0.02 | 1.2 |
| vpn | 120 | 0.99 | 0.81 | 0.00 | 0.03 | 0.01 | 35.8 |

Usual-context legitimate logins that were challenged: 2. Reasons (most common):

- 1 x impossible travel # km in #.# h; unusual hour #:#
- 1 x unfamiliar network #.#.#.#/#; new city Nairobi; # recent failures on account, # accounts failed from IP

Mistyped-password legitimate attempts (all conditions reject them at the password): 145 over all runs.