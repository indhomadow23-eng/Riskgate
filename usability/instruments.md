# Usability study instruments

These are the instruments described in Section 3.3.3. Print one pre-study
questionnaire per participant and **two** post-condition questionnaires
(one after each condition). Conditions are labelled to participants only as
"System A" and "System B"; the researcher keeps the key (order sheet).

---

## 1. Participant information sheet and consent (summary)

- Purpose: to compare two ways of signing in to university web systems.
- What you will do: sign in to two test applications several times under two
  systems (~40 minutes), complete short questionnaires and a short interview.
- You use a **test account** created for this study, never your real university account.
- Data collected: questionnaire answers, login times, number of verification
  prompts, and technical data from the test network (IP address, device
  identifier). Data is linked only to a participant code (e.g. P07).
- Participation is voluntary; you may withdraw at any time without giving a reason.
- At the end you will be shown how to remove the test account from your authenticator app.

Consent: ☐ I have read the information above and agree to take part.
Signature: ____________  Date: ________  Participant code: ______

---

## 2. Pre-study questionnaire

1. Age group: ☐ 18–24 ☐ 25–34 ☐ 35–44 ☐ 45+
2. Role: ☐ Undergraduate student ☐ Postgraduate student ☐ Academic staff ☐ Administrative staff
3. Field: ☐ Computing / IT ☐ Engineering / science ☐ Business / social sciences ☐ Health ☐ Other
4. How often do you sign in to web systems (email, LMS, portals)? ☐ Several times a day ☐ Daily ☐ Weekly
5. Have you used Single Sign-On (one login for many systems)? ☐ Yes ☐ No ☐ Not sure
6. Have you used multi-factor authentication (codes or phone approval)? ☐ Never ☐ Occasionally ☐ Regularly
7. Which have you used? ☐ SMS code ☐ Authenticator-app code ☐ Push approval ☐ Security key ☐ None

---

## 3. Post-condition questionnaire (complete after EACH system)

System: ☐ A ☐ B   Participant code: ______

### 3a. System Usability Scale (Brooke, 1996)
1 = Strongly disagree … 5 = Strongly agree

| # | Statement | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| SUS1 | I think that I would like to use this system frequently. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SUS2 | I found the system unnecessarily complex. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SUS3 | I thought the system was easy to use. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SUS4 | I think that I would need the support of a technical person to be able to use this system. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SUS5 | I found the various functions in this system were well integrated. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SUS6 | I thought there was too much inconsistency in this system. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SUS7 | I would imagine that most people would learn to use this system very quickly. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SUS8 | I found the system very cumbersome to use. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SUS9 | I felt very confident using the system. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SUS10 | I needed to learn a lot of things before I could get going with this system. | ☐ | ☐ | ☐ | ☐ | ☐ |

### 3b. Perceived security (adapted from Wiefling et al., 2020)
| # | Statement | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| SEC1 | This sign-in method protects my account well against attackers. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SEC2 | Someone who stole my password could not easily get into my account. | ☐ | ☐ | ☐ | ☐ | ☐ |
| SEC3 | I would trust this sign-in method for important systems (e.g. finance, grades). | ☐ | ☐ | ☐ | ☐ | ☐ |
| SEC4 | I felt safe using this sign-in method. | ☐ | ☐ | ☐ | ☐ | ☐ |

### 3c. Perceived ease of use (adapted from Davis, 1989)
| # | Statement | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| EOU1 | Signing in with this method was clear and understandable. | ☐ | ☐ | ☐ | ☐ | ☐ |
| EOU2 | Signing in with this method did not require much mental effort. | ☐ | ☐ | ☐ | ☐ | ☐ |
| EOU3 | I found it easy to get to my applications with this method. | ☐ | ☐ | ☐ | ☐ | ☐ |
| EOU4 | Overall, I found this sign-in method easy to use. | ☐ | ☐ | ☐ | ☐ | ☐ |

Comments (optional): ______________________________________________

---

## 4. Task script (same for both systems)

| Task | Description | Expected adaptive behaviour |
|---|---|---|
| T1 | Sign in to App 1 (OIDC) from the lab PC. Sign out. Repeat 3 times. | Password only (low risk) |
| T2 | While signed in, open App 2 (SAML/OIDC). | No login (SSO session) |
| T3 | Sign in to App 1 from the second laptop (new device). | Step-up to second factor |
| T4 | Connect the lab VPN (exit abroad) and sign in to App 1. | Step-up or deny |

Order sheet: participants with an odd code start with System A = adaptive,
even codes start with System A = static (or use a random allocation list
generated before the study). Record the allocation in `order` (AS or SA).

---

## 5. Post-study interview guide (5 minutes)

1. Which system did you prefer, A or B? Why?
2. Was any step confusing or annoying? Which one?
3. Did you feel equally protected with both systems? Why / why not?
4. When System A/B asked for an extra code only sometimes, how did that feel?
5. Would you be comfortable with this method on your real university account?
