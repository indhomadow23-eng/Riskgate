# Keycloak for beginners (in this project)

## What Keycloak is, in one minute

Keycloak is the **identity provider**: the one place where people sign in. The University Portal
(and any other app) never sees a password - it sends the user to Keycloak, Keycloak checks who they
are, and sends them back with a "this is Amina, a student" ticket (OpenID Connect). That is
**single sign-on (SSO)**. Your thesis plugs the risk engine into exactly this sign-in step.

Think of Keycloak as the university's **ID office**: it keeps the list of people (users), which
departments they belong to (groups), what they are allowed to do (roles), and the rules at the
door (authentication flows).

## The ten words you need

| Word | Meaning | In this lab |
|---|---|---|
| **Realm** | a separate world of users, settings and apps | `static` (System B, code every time) and `adaptive` (System A, your risk engine). `master` is only for the Keycloak administrator |
| **Client** | an app that uses Keycloak for sign-in | `demo-app` (University Portal), `risk-dashboard` (security dashboard) |
| **User** | a person's account | students, staff, IT, study participants `p01`-`p45` |
| **Group** | a folder of users, can be nested | Students / Staff / IT Department / Research Study |
| **Role** | a permission | `student`, `staff`, `lecturer`, `it-helpdesk`, `risk-admin` ... |
| **Group role** | every member of the group gets it automatically | all of *Security Operations* get `risk-admin` (dashboard access) |
| **Authentication flow** | the steps at sign-in | `adaptive-browser`: password → **risk assessment** → code if MEDIUM / HIGH → block if CRITICAL |
| **Required action** | something the user must do at next sign-in | *Configure OTP* (scan the QR code), *Update password* |
| **Credential** | a password or an authenticator app (OTP) | user → *Credentials* tab |
| **Events** | the log of sign-ins and failures | realm → *Events* |

## Signing in to the admin console

1. Copy the Keycloak administrator password (PowerShell, in the `adaptive-mfa` folder):
   `(Select-String -Path keycloak\.env -Pattern '^KC_ADMIN_PASSWORD=').Line.Split('=',2)[1] | Set-Clipboard`
2. Open https://sso.unilab.test/admin → username `admin` → paste (Ctrl+V).
3. **Top left: the realm switcher.** Choose **adaptive** - almost everything you will show is there.

## The university directory (what is set up)

```
UniLab University (realm "adaptive", the same in "static")
├── Students
│   ├── Undergraduate ......... amina.wanjiru, brian.otieno, faith.chebet, kevin.mwangi,
│   │                           grace.akinyi, george.omondi (graduated - account disabled)
│   └── Postgraduate .......... mercy.njeri (MSc Cyber Security), samuel.ouma (PhD)
├── Staff
│   ├── Academic .............. joseph.kamau (Senior Lecturer), lucy.wambui (Lecturer)
│   └── Administrative ........ peter.ndungu (Registry), esther.atieno (Finance)
├── IT Department
│   ├── Helpdesk .............. tom.kibet       → may manage users in the admin console
│   └── Security Operations ... ruth.nyambura, secadmin → risk dashboard (role risk-admin)
└── Research Study
    └── Participants .......... p01 - p45 (the usability study)
```

Every user has **University details**: student/staff number, department, faculty and position
(user → *Details*, scroll down). All people are fictional. Students and staff use the lab test
password `Lab-Test-Pass-2026` (the default in `keycloak/setup_realms.py`) and scan a QR code at
their first sign-in. `.\lab.ps1 start` rebuilds this directory; your changes to existing users are kept.

## Everyday tasks (click paths, realm "adaptive")

| Task | Where |
|---|---|
| Find a person | **Users** → search box (name, username or e-mail) |
| See who is in a department | **Groups** → *Students* → *Undergraduate* → **Members** |
| Add a new student | **Users** → *Add user* → fill in → *Join groups* → *Students/Undergraduate* → *Create*; then **Credentials** → *Set password* (Temporary: on) |
| Move someone to another group | user → **Groups** tab → *Join group* / *Leave* |
| Reset a forgotten password | user → **Credentials** → *Reset password* (Temporary: on = they choose a new one at sign-in) |
| Lost phone / new authenticator | user → **Credentials** → delete the *otp* row; at next sign-in they scan a new QR code |
| Unlock after too many wrong passwords | user → toggle at the top shows "temporarily locked" → *Unlock* (or **Realm settings → Security defenses → Brute force detection**) |
| Disable a leaver | user → **Enabled** off (see george.omondi) - the account is kept but cannot sign in |
| See who is signed in now, sign them out | **Sessions** (or user → **Sessions** → *Sign out*) |
| See sign-ins and failures | **Events** → *User events* (filter by user or type LOGIN_ERROR) |
| See the adaptive sign-in steps | **Authentication** → **adaptive-browser** (the risk assessment and the two conditional code steps) |
| Who may use the dashboard | **Realm roles** → *risk-admin* → **Users in role** (members of Security Operations) |
| Let users register themselves | **Realm settings** → **Login** → *User registration* |

## Delegated administration (looks advanced, and it is real)

The **Helpdesk** group has limited admin rights: it can find users, reset passwords and remove
authenticators, but cannot change the sign-in flows, clients or the risk policy. Show it:

1. Open a private window: https://sso.unilab.test/admin/adaptive/console
2. Sign in as `tom.kibet` (lab password; first time: scan a QR code).
   This sign-in itself goes through **your adaptive risk engine**.
3. He sees *Users* and *Groups* only - not *Authentication* or *Clients*.

This is the **principle of least privilege**: helpdesk staff do daily account work, security
analysts watch the dashboard, and only the Keycloak administrator changes the system.

## What to show your supervisor (3 minutes)

1. **Groups** → the university tree and its members; **Realm roles** → `risk-admin`.
2. **Users** → *amina.wanjiru* → Details (University details), Groups, Credentials (OTP).
3. **Authentication** → *adaptive-browser*: "this is where my risk engine sits in the sign-in".
4. **Events**: the sign-ins you just did, next to the same sign-ins on the risk dashboard.
5. `.\lab.ps1 demo-alert` → https://mail.unilab.test → "No, it wasn't me" → dashboard notification.

## Good to know

- Change things in the **adaptive** realm for the demo; the **static** realm is the comparison system.
- Do not edit the flows by hand before the user study - `setup_realms.py` builds them, and the
  thesis describes them as built.
- If something looks wrong, `.\lab.ps1 start` sets the realms, groups and directory up again.
- `.\lab.ps1 reset -Yes` deletes **everything** (all users, history) - only before the user study.
