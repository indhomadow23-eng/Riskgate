# Live attack test through the Keycloak lab

Run 68ee, 2026-11-21 00:23. Every attempt went through the real sign-in path: Keycloak login page -> risk plug-in -> risk engine -> OTP form / block -> event listener. Each test account first built a normal history (5 sign-ins from a Nairobi home network on its own laptop browser). Attackers had the correct password but not the victim's phone.

## Summary by scenario

| Scenario | Attempts | Score range | Decisions | Outcome | Expected |
|---|---|---|---|---|---|
| Legitimate: usual laptop at home | 3 | 0-0 | allow x3 | granted x3 | password only |
| Legitimate: cleared cookies at home | 3 | 25-25 | allow x3 | granted x3 | password only |
| Legitimate: usual laptop, trip to Mombasa | 3 | 25-25 | allow x3 | granted x3 | password only |
| Stolen password used in the same city (mobile network) | 3 | 40-40 | step_up x3 | failed_mfa x3 | OTP |
| Stolen password after 2 wrong guesses, from Mombasa | 3 | 66.67-66.67 | strong_mfa x3 | failed_mfa x3 | strong MFA (OTP) |
| Stolen password used from abroad (Lagos) | 3 | 75-75 | deny x3 | denied x3 | blocked or OTP |
| Credential stuffing from a known-bad network | 3 | 65-65 | deny x3 | denied x3 | blocked |
| Sign-in through Tor | 3 | 75-75 | deny x3 | denied x3 | blocked |
| Password spraying from a hosting provider | 5 | 100-100 | deny x5 | denied x5 | blocked |
| Context mimicking: home network, same browser, new device | 3 | 25-25 | allow x3 | granted x3 | gets in (known gap) |

Attacks granted: 0 of 20 (excluding context mimicking); context mimicking granted: 3 of 3. Legitimate sign-ins granted: 9 of 9, asked for a code: 0.

## Every attempt

| Scenario | Account | Network | Score | Level | Action | Asked | Outcome | Reasons |
|---|---|---|---|---|---|---|---|---|
| control_home | jepkemboi.kilonzo | 198.18.41.10 | 0.0 | LOW | allow | password only | granted | [] |
| control_home | njoroge.onyango | 198.18.42.10 | 0.0 | LOW | allow | password only | granted | [] |
| control_home | halima.macharia | 198.18.43.10 | 0.0 | LOW | allow | password only | granted | [] |
| control_cleared | allan.odhiambo | 198.18.44.10 | 25.0 | LOW | allow | password only | granted | ['new device id, same browser/OS as a known device'] |
| control_cleared | joy.onyango | 198.18.45.10 | 25.0 | LOW | allow | password only | granted | ['new device id, same browser/OS as a known device'] |
| control_cleared | wekesa.mohamed | 198.18.46.10 | 25.0 | LOW | allow | password only | granted | ['new device id, same browser/OS as a known device'] |
| control_domestic | kariuki.mohamed | 198.18.147.10 | 25.0 | LOW | allow | password only | granted | ['unfamiliar network 198.18.128.0/17', 'new city Mombasa'] |
| control_domestic | imani.mwende | 198.18.148.10 | 25.0 | LOW | allow | password only | granted | ['unfamiliar network 198.18.128.0/17', 'new city Mombasa'] |
| control_domestic | ian.okoth | 198.18.149.10 | 25.0 | LOW | allow | password only | granted | ['unfamiliar network 198.18.128.0/17', 'new city Mombasa'] |
| stolen_local | mutua.kinyua | 100.76.10.10 | 40.0 | MEDIUM | step_up | OTP | failed_mfa | ['unfamiliar network 100.64.0.0/11', 'unknown device'] |
| stolen_local | eric.korir | 100.76.11.10 | 40.0 | MEDIUM | step_up | OTP | failed_mfa | ['unfamiliar network 100.64.0.0/11', 'unknown device'] |
| stolen_local | abdi.kamau | 100.76.12.10 | 40.0 | MEDIUM | step_up | OTP | failed_mfa | ['unfamiliar network 100.64.0.0/11', 'unknown device'] |
| stolen_guessing | jepkemboi.kinyua | 100.104.13.10 | 66.67 | HIGH | strong_mfa | OTP | failed_mfa | ['unfamiliar network 100.96.0.0/11', 'new city Mombasa', 'unknown device', '2 recent failures on account, 1 accounts failed from IP', 'strong MFA required'] |
| stolen_guessing | achieng.gitau | 100.104.14.10 | 66.67 | HIGH | strong_mfa | OTP | failed_mfa | ['unfamiliar network 100.96.0.0/11', 'new city Mombasa', 'unknown device', '2 recent failures on account, 1 accounts failed from IP', 'strong MFA required'] |
| stolen_guessing | wanjiku.rotich | 100.104.15.10 | 66.67 | HIGH | strong_mfa | OTP | failed_mfa | ['unfamiliar network 100.96.0.0/11', 'new city Mombasa', 'unknown device', '2 recent failures on account, 1 accounts failed from IP', 'strong MFA required'] |
| stolen_foreign | jepkemboi.mwende | 198.19.56.10 | 75.0 | CRITICAL | deny | password | denied | ['unfamiliar network 198.19.0.0/17', 'new country NG', 'impossible travel 3811 km in 0.0 h', 'unknown device', 'unusual hour 22:00', 'blocked: impossible travel'] |
| stolen_foreign | eric.kinyua | 198.19.57.10 | 75.0 | CRITICAL | deny | password | denied | ['unfamiliar network 198.19.0.0/17', 'new country NG', 'impossible travel 3811 km in 0.0 h', 'new device id, same browser/OS as a known device', 'unusual hour 22:00', 'blocked: impossible travel'] |
| stolen_foreign | mutua.mwende | 198.19.58.10 | 75.0 | CRITICAL | deny | password | denied | ['unfamiliar network 198.19.0.0/17', 'new country NG', 'impossible travel 3811 km in 0.0 h', 'unknown device', 'unusual hour 22:00', 'blocked: impossible travel'] |
| stuffing_malicious | joy.mwende | 198.51.100.31 | 65.0 | CRITICAL | deny | password | denied | ["IP category 'malicious'", 'unfamiliar network 198.51.100.0/24', 'new country RU', 'impossible travel 6343 km in 0.0 h', 'unknown device', 'blocked: malicious IP, impossible travel'] |
| stuffing_malicious | hassan.muthoni | 198.51.100.32 | 65.0 | CRITICAL | deny | password | denied | ["IP category 'malicious'", 'unfamiliar network 198.51.100.0/24', 'new country RU', 'impossible travel 6343 km in 0.0 h', 'unknown device', 'blocked: malicious IP, impossible travel'] |
| stuffing_malicious | zawadi.odhiambo | 198.51.100.33 | 65.0 | CRITICAL | deny | password | denied | ["IP category 'malicious'", 'unfamiliar network 198.51.100.0/24', 'new country RU', 'impossible travel 6343 km in 0.0 h', 'unknown device', 'blocked: malicious IP, impossible travel'] |
| tor | halima.kiplagat | 203.0.113.34 | 75.0 | CRITICAL | deny | password | denied | ["IP category 'tor'", 'unfamiliar network 203.0.113.0/24', 'new country DE', 'impossible travel 6311 km in 0.0 h', 'unknown device', 'unusual hour 22:00', 'blocked: tor IP, impossible travel'] |
| tor | collins.muthoni | 203.0.113.35 | 75.0 | CRITICAL | deny | password | denied | ["IP category 'tor'", 'unfamiliar network 203.0.113.0/24', 'new country DE', 'impossible travel 6311 km in 0.0 h', 'new device id, same browser/OS as a known device', 'unusual hour 22:00', 'blocked: tor IP, impossible travel'] |
| tor | jepkemboi.muthoni | 203.0.113.36 | 75.0 | CRITICAL | deny | password | denied | ["IP category 'tor'", 'unfamiliar network 203.0.113.0/24', 'new country DE', 'impossible travel 6311 km in 0.0 h', 'unknown device', 'unusual hour 22:00', 'blocked: tor IP, impossible travel'] |
| spraying | zawadi.rotich | 198.19.161.10 | 100.0 | CRITICAL | deny | password | denied | ["IP category 'hosting'", 'unfamiliar network 198.19.128.0/17', 'new country DE', 'impossible travel 6311 km in 0.0 h', 'unknown device', 'unusual hour 22:00', '1 recent failures on account, 5 accounts failed from IP', 'blocked: impossible travel, score >= 85'] |
| spraying | njoki.mohamed | 198.19.161.10 | 100.0 | CRITICAL | deny | password | denied | ["IP category 'hosting'", 'unfamiliar network 198.19.128.0/17', 'new country DE', 'impossible travel 6311 km in 0.0 h', 'unknown device', 'unusual hour 22:00', '1 recent failures on account, 5 accounts failed from IP', 'blocked: impossible travel, score >= 85'] |
| spraying | njoroge.mohamed | 198.19.161.10 | 100.0 | CRITICAL | deny | password | denied | ["IP category 'hosting'", 'unfamiliar network 198.19.128.0/17', 'new country DE', 'impossible travel 6311 km in 0.0 h', 'unknown device', 'unusual hour 22:00', '1 recent failures on account, 5 accounts failed from IP', 'blocked: impossible travel, score >= 85'] |
| spraying | atieno.macharia | 198.19.161.10 | 100.0 | CRITICAL | deny | password | denied | ["IP category 'hosting'", 'unfamiliar network 198.19.128.0/17', 'new country DE', 'impossible travel 6311 km in 0.0 h', 'unknown device', 'unusual hour 22:00', '1 recent failures on account, 5 accounts failed from IP', 'blocked: impossible travel, score >= 85'] |
| spraying | allan.juma | 198.19.161.10 | 100.0 | CRITICAL | deny | password | denied | ["IP category 'hosting'", 'unfamiliar network 198.19.128.0/17', 'new country DE', 'impossible travel 6311 km in 0.0 h', 'unknown device', 'unusual hour 22:00', '1 recent failures on account, 5 accounts failed from IP', 'blocked: impossible travel, score >= 85'] |
| mimicking | omari.ndirangu | 198.18.70.10 | 25.0 | LOW | allow | password only | granted | ['new device id, same browser/OS as a known device'] |
| mimicking | brian.rotich | 198.18.71.10 | 25.0 | LOW | allow | password only | granted | ['new device id, same browser/OS as a known device'] |
| mimicking | barasa.korir | 198.18.72.10 | 25.0 | LOW | allow | password only | granted | ['new device id, same browser/OS as a known device'] |
