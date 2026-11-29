# Signal analysis (final adaptive engine, attempts with a correct password)

Legitimate logins: 3000; core attack attempts reaching the risk step: 1928.

| Signal | Weight | Mean score, legitimate | Mean score, attacks | Share of attacks with score > 0 | AUC (signal alone) |
|---|---|---|---|---|---|
| IP reputation | 0.25 | 0.024 | 0.228 | 33.2% | 0.648 |
| Geolocation / impossible travel | 0.25 | 0.079 | 0.856 | 96.4% | 0.951 |
| Device | 0.25 | 0.080 | 1.000 | 100.0% | 0.960 |
| Time of access | 0.10 | 0.048 | 0.303 | 30.3% | 0.628 |
| Failed logins | 0.15 | 0.021 | 0.256 | 30.8% | 0.630 |
| **Combined score R** | | 0.054 | 0.590 | | 0.999 |

## Mean signal scores by scenario

| Scenario | n | IP reputation | Geolocation / impossible travel | Device | Time of access | Failed logins | Mean R |
|---|---|---|---|---|---|---|---|
| cleared_cookies | 120 | 0.00 | 0.01 | 1.00 | 0.06 | 0.02 | 0.261 |
| context_mimicking | 600 | 0.00 | 0.01 | 1.00 | 0.01 | 0.00 | 0.253 |
| credential_stuffing | 137 | 0.39 | 0.81 | 1.00 | 0.39 | 0.08 | 0.603 |
| domestic_travel | 120 | 0.00 | 0.27 | 0.00 | 0.08 | 0.01 | 0.077 |
| impossible_travel | 600 | 0.00 | 1.00 | 1.00 | 0.16 | 0.01 | 0.518 |
| international_travel | 120 | 0.00 | 0.74 | 0.00 | 0.13 | 0.01 | 0.200 |
| mfa_fatigue | 567 | 0.32 | 0.80 | 1.00 | 0.35 | 0.79 | 0.684 |
| new_device | 120 | 0.00 | 0.01 | 1.00 | 0.04 | 0.01 | 0.258 |
| password_spraying | 24 | 0.60 | 0.78 | 1.00 | 0.62 | 0.95 | 0.801 |
| stolen_credentials | 600 | 0.32 | 0.77 | 1.00 | 0.37 | 0.00 | 0.560 |
| usual | 2400 | 0.00 | 0.01 | 0.00 | 0.04 | 0.02 | 0.010 |
| vpn | 120 | 0.60 | 0.80 | 0.00 | 0.03 | 0.01 | 0.354 |

Usual-context legitimate logins that were challenged: 17. Reasons (most common):

- 16 x impossible travel # km in #.# h
- 1 x impossible travel # km in #.# h; unusual hour #:#

Mistyped-password legitimate attempts (all conditions reject them at the password): 145 over all runs.