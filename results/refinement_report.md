# VPN refinement: before / after

Runs: 10 (seeds 1, 2, 3, 4, 5, 6, 7, 8, 9, 10). Same traffic in every column. Brackets are Wilson 95% confidence intervals; p-values are exact McNemar tests on the paired attempts (before vs after).

| Policy | VPN refinement | Legitimate logins | Challenged | Wrongly blocked | Core attacks granted | Context mimicking granted |
|---|---|---|---|---|---|---|
| Final model | off | 10000 | 8.93% [8.39, 9.50] | 1 (0.01% [0.00, 0.06]) | 0.10% [0.05, 0.19] | 98.20% [97.52, 98.70] |
| Final model | on | 10000 | 8.93% [8.39, 9.50] | 0 (0.00% [0.00, 0.04]) | 0.10% [0.05, 0.19] | 98.20% [97.52, 98.70] |
| Middle ground (new device needs code) | off | 10000 | 15.96% [15.26, 16.69] | 1 (0.01% [0.00, 0.06]) | 0.01% [0.00, 0.07] | 0.00% [0.00, 0.19] |
| Middle ground (new device needs code) | on | 10000 | 15.96% [15.26, 16.69] | 0 (0.00% [0.00, 0.04]) | 0.01% [0.00, 0.07] | 0.00% [0.00, 0.19] |

| Policy | Outcome | Only before | Only after | p-value |
|---|---|---|---|---|
| Final model | Legitimate login blocked | 1 | 0 | 1 |
| Final model | Core attack granted | 0 | 0 | 1 |
| Middle ground (new device needs code) | Legitimate login blocked | 1 | 0 | 1 |
| Middle ground (new device needs code) | Core attack granted | 0 | 0 | 1 |

Reading: the refinement turns the block on a user returning from a VPN into a one-time code request. Attack outcomes are compared pair by pair; a change of zero means no attack in the simulated traffic gained access because of it. It stays off in the final model (config: travel_soft_after_vpn) and is offered as a deployment option.
