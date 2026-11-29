# Uganda scenario: live sign-ins through the Keycloak lab

2026-11-29 23:53. Ugandan users (homes in Kampala, Mbarara, Mbale) first built a normal history of 5 sign-ins from home on their own laptop. Attackers had the right password but not the victim's phone. Every attempt went through Keycloak, the risk plug-in and the risk engine.

| Case | Account | Network | Score | Level | Decision | Asked | Outcome | Expected |
|---|---|---|---|---|---|---|---|---|
| New user: sign-up from home broadband in Kampala | doreen.mukasa | 198.18.220.30 |  |  | registration |  | approved | approved |
| New user: sign-up from the mobile network in Mbale | emmanuel.masaba | 198.18.253.143 |  |  | registration |  | approved | approved |
| New user: sign-up through a VPN in Amsterdam | martha.byaruhanga | 198.19.220.144 |  |  | registration |  | pending | pending |
| Sign-up through Tor | hassan.wamala | 203.0.113.145 |  |  | registration |  | blocked | blocked |
| Sign-up from a known-bad network in Bucharest | esther.nandutu | 198.19.230.146 |  |  | registration |  | blocked | blocked |
| Legitimate: usual laptop at home | brenda.nsubuga | 198.18.209.65 | 0.0 | LOW | allow | password only | granted | LOW, password only |
| Legitimate: usual laptop at home | ronald.ssemwanga | 198.18.210.72 | 0.0 | LOW | allow | password only | granted | LOW, password only |
| Legitimate: usual laptop at home in Mbarara | isaac.kyomuhendo | 198.18.241.149 | 0.0 | LOW | allow | password only | granted | LOW, password only |
| Legitimate: usual laptop at home in Mbarara | arnold.atuhaire | 198.18.241.150 | 0.0 | LOW | allow | password only | granted | LOW, password only |
| Legitimate: usual laptop on campus Wi-Fi in Kampala | denis.nsubuga | 198.18.249.151 | 15.0 | LOW | allow | password only | granted | LOW, password only |
| Legitimate: usual laptop on campus Wi-Fi in Kampala | sandra.kato | 198.18.249.152 | 15.0 | LOW | allow | password only | granted | LOW, password only |
| Legitimate: trip from Kampala to Mbarara, own laptop | fiona.kato | 198.18.241.153 | 25.0 | LOW | allow | password only | granted | LOW, password only |
| Legitimate: trip from Kampala to Mbarara, own laptop | sandra.nalwoga | 198.18.241.154 | 25.0 | LOW | allow | password only | granted | LOW, password only |
| Legitimate: new phone on the mobile network in Kampala | fiona.ssali | 198.18.233.121 | 40.0 | MEDIUM | step_up | OTP | granted | MEDIUM, one-time code |
| Legitimate: new phone on the mobile network in Kampala | ismail.mukasa | 198.18.234.128 | 40.0 | MEDIUM | step_up | OTP | granted | MEDIUM, one-time code |
| Legitimate: Mbale student with a new laptop, visiting Kampala | allan.khaukha | 198.18.219.135 | 50.0 | MEDIUM | step_up | OTP | granted | MEDIUM, one-time code |
| Legitimate: Mbale student with a new laptop, visiting Kampala | emmanuel.nambozo | 198.18.220.142 | 50.0 | MEDIUM | step_up | OTP | granted | MEDIUM, one-time code |
| Attack: stolen password used in Kampala (attacker's phone) | winnie.nsubuga | 198.18.237.149 | 40.0 | MEDIUM | step_up | OTP | failed_mfa | MEDIUM, stopped at code |
| Attack: stolen password used in Kampala (attacker's phone) | mercy.kintu | 198.18.238.156 | 40.0 | MEDIUM | step_up | OTP | failed_mfa | MEDIUM, stopped at code |
| Attack: stolen password from Mbale after 2 wrong guesses | rashid.wasswa | 198.18.253.161 | 66.67 | HIGH | strong_mfa | OTP | failed_mfa | HIGH, stopped at strong MFA |
| Attack: stolen password from Mbale after 2 wrong guesses | edgar.kato | 198.18.253.162 | 66.67 | HIGH | strong_mfa | OTP | failed_mfa | HIGH, stopped at strong MFA |
| Attack: stolen password used from Lagos, Nigeria | allan.nansubuga | 198.19.42.177 | 75.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: stolen password used from Lagos, Nigeria | arnold.mutebi | 198.19.43.184 | 75.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: stolen password from a Mumbai data centre, India | joel.tumusiime | 198.19.200.165 | 75.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: stolen password from a Mumbai data centre, India | shamim.twinomujuni | 198.19.200.166 | 75.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: stolen password from a Tel Aviv server, Israel | brenda.kintu | 198.19.210.167 | 65.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: stolen password from a Tel Aviv server, Israel | martha.lubega | 198.19.210.168 | 65.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: stolen password through a VPN in Amsterdam, Netherlands | ivan.khaukha | 198.19.220.169 | 75.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: stolen password through a VPN in Amsterdam, Netherlands | sharifah.namono | 198.19.220.170 | 75.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: credential stuffing from a known-bad network in Bucharest, Romania | winnie.nansubuga | 198.19.230.171 | 65.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: credential stuffing from a known-bad network in Bucharest, Romania | doreen.ssali | 198.19.230.172 | 65.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: sign-in through Tor | fiona.kyomuhendo | 203.0.113.173 | 75.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: sign-in through Tor | agnes.ahimbisibwe | 203.0.113.174 | 75.0 | CRITICAL | deny | password | denied | CRITICAL, blocked |
| Attack: context mimicking (victim's home network and browser type, new device) | mercy.namubiru | 198.18.221.21 | 25.0 | LOW | allow | password only | granted | LOW, gets in (known gap) |
| Attack: context mimicking (victim's home network and browser type, new device) | hassan.kintu | 198.18.222.28 | 25.0 | LOW | allow | password only | granted | LOW, gets in (known gap) |
| New user: second device (phone, mobile network) right after sign-up | doreen.mukasa | 198.18.236.30 | 52.5 | MEDIUM | step_up | OTP | granted | MEDIUM, one-time code |
| Attack: new account targeted from Tel Aviv after 2 wrong guesses | doreen.mukasa | 198.19.210.142 | 69.17 | HIGH | strong_mfa | OTP | failed_mfa | HIGH, stopped at strong MFA |
| Attack: new account targeted from Lagos after 3 wrong guesses | emmanuel.masaba | 198.19.22.37 | 77.5 | HIGH | strong_mfa | OTP | failed_mfa | HIGH, stopped at strong MFA |

Attacks granted: 0 of 18 (excluding context mimicking: 2 of 2 got in). Legitimate sign-ins granted: 13 of 13, of which asked for a code: 5.
