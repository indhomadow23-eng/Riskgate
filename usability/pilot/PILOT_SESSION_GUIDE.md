# Pilot user study: researcher guide

A small, real study (8–12 participants) that gives honest SUS, login-time and
perceived-security numbers for Section 4.4, reported as a **pilot**. About 20–25 minutes
per participant. Print one `Pilot_Study_Pack.docx` per participant.

## What changes from the full protocol (say this in the thesis)

| Full protocol (`usability/instruments.md`) | Pilot | Why |
|---|---|---|
| ~32 participants | 8–12 | time; reported as a pilot, mainly descriptive |
| T1 routine sign-in ×3 | kept | |
| T2 second app (SSO) | dropped | the lab portal is one application |
| T3 new device | kept: a second browser (Edge or a private window) | a new device cookie, as the risk engine sees a new device |
| T4 VPN abroad | dropped | the lab runs on this PC, so a real VPN does not change the address the risk engine sees; VPN behaviour is covered by the simulation (Section 4.3) |

## Before the first participant (once)

```powershell
.\lab.ps1 reset -Yes
```
```powershell
.\lab.ps1 study
```

Participants then see only **System A (adaptive)** and **System B (static)**. Accounts `p01`–`p45`
exist in both systems with the lab password `Lab-Test-Pass-2026`. Give participant P01 the
account `p01`, P02 `p02`, and so on.

**Order (counterbalancing):** odd codes (P01, P03 …) use System A first → order `AS`;
even codes (P02, P04 …) use System B first → order `SA`. Circle it on the record sheet.

## One session

1. **Consent and "About you"** (pages 1–2 of the pack). Check they have an authenticator app.
2. **First system** (A or B according to the order). Use the portal links below; the `task=` part
   is written to `logins.csv` with each sign-in time.
   - **Set-up** – `https://portal.unilab.test/?task=setup` → sign in, scan the QR code, enter the code.
     Not analysed (it is the same one-time step in both systems).
   - **T1 ×3** – `https://portal.unilab.test/?task=T1` → sign in, then *Sign out*. Repeat three times.
   - **T3** – open **Edge** (or a private window) → `https://portal.unilab.test/?task=T3` → sign in.
     Close that browser afterwards.
   - On the record sheet tick for each row: *Code asked?* and *Worked?*
3. **Questionnaire for that system** (page "After using System A" or "B"). Let them fill it in alone.
4. **Second system**: repeat steps 2–3. For the new-device task use a fresh private window again.
5. **Interview** (5 questions, you write the answers).
6. Show them how to delete the two test entries from their authenticator app.

Do not tell participants which system is adaptive until the end (if at all). Do not help them
during the tasks unless they are stuck, and note it if you do.

## After the sessions: get the login times

From the `adaptive-mfa\keycloak` folder:

```powershell
docker compose cp demo-app:/logs/logins.csv ..\usability\pilot\logins.csv
```

Each row is `ts, realm, username, task, login_time_s` (`realm` is `adaptive` or `static`).

## Enter the data

**`usability/responses.csv`** (copy of `responses_template.csv`) – two rows per participant,
copied from the paper questionnaires:

| Column | Value |
|---|---|
| participant | `P01` … |
| order | `AS` or `SA` |
| condition | `adaptive` for the System A page, `static` for the System B page |
| role | `student` or `staff` |
| sus1–sus10, sec1–sec4, eou1–eou4 | the ticked number 1–5, exactly as ticked (the script recodes SUS) |
| comment | their comment, if any |

**`usability/tasks.csv`** (copy of `tasks_template.csv`) – one row per T1 and T3 sign-in
(leave out `setup`):

| Column | Value |
|---|---|
| participant | `P01` (account `p01`) |
| condition | `realm` from logins.csv (`adaptive` / `static`) |
| task | `T1` or `T3` |
| repetition | 1, 2, 3 for T1; 1 for T3 |
| login_time_s | `login_time_s` from logins.csv |
| mfa_prompts | 1 if a code was asked, else 0 (record sheet) |
| outcome | `success` if it worked, otherwise `fail` |

Save both in Excel with **Save As → CSV UTF-8 (Comma delimited)**. Then:

```powershell
python -m analysis.usability_analysis
```

Results: `results/usability_report.md` and `results/figures/fig_sus_paired.png`.

## Reporting a pilot honestly

- Report the real n, and every exclusion with its reason.
- With 8–12 people, lead with descriptive results (means, medians, SUS grade, login times and
  prompts per task). Give the test results, but say the sample is too small for firm conclusions.
- Say which tasks were dropped and why (table above), and recommend the full study as future work.
- Never mix in numbers from other studies or from the demo-data generator.
