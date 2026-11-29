"""Live attack test: real sign-ins through the running Keycloak lab (Section 4.x).

Unlike the simulation, every attempt here goes through the real system: Keycloak's sign-in
pages, the risk-assessment plug-in, the risk engine service, the OTP form and the event
listener. The script plays both the legitimate users and the attackers.

How it works
  * Creates fresh test accounts in the 'adaptive' realm (random password, never printed),
    each with an authenticator app (TOTP) enrolled by the script itself.
  * Builds a normal history for each account: 5 sign-ins from home (a Nairobi residential
    network) on the user's own laptop browser (device cookie kept).
  * Runs attack scenarios and legitimate controls. The network an attempt comes from is set
    with X-Forwarded-For, which Keycloak trusts in this lab (KC_PROXY_HEADERS=xforwarded),
    using the lab's synthetic GeoIP table (residential / hosting / Tor / malicious ranges).
    An attacker has the right password but not the victim's phone, and a fresh browser.
  * Reads the risk engine's decision (score, level, reasons) for every attempt and writes
    results/live_attack_report.md and results/live_attack.csv.
  * Deletes the test accounts from Keycloak afterwards (their history stays in the risk
    engine, so the attempts can be shown on the dashboard).

Run with the lab started (.\\lab.ps1 start):
    python -m simulation.live_attack
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import hmac
import html
import http.cookiejar
import json
import re
import secrets
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REALM, CLIENT = "adaptive", "demo-app"
PUBLIC_SSO = "https://sso.unilab.test"
REDIRECT = "https://portal.unilab.test/callback/adaptive"
# Real browsers students use: each test account keeps one of these as its own laptop or phone.
UA_VICTIMS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (Linux; Android 14; SM-A155F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.86 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; TECNO KI5q) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.6668.100 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0",
]
# Attackers' own machines (a different browser / OS from the victim's).
UA_ATTACKERS = [
    "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0",
]

# Fictional students (Kenyan university context). Names already in the directory are skipped.
FIRST_NAMES = ["Wanjiku", "Achieng", "Njoki", "Mumbi", "Wairimu", "Atieno", "Nekesa", "Chepkoech", "Jepkemboi",
               "Moraa", "Kerubo", "Nafula", "Halima", "Zawadi", "Imani", "Sharon", "Diana", "Cynthia", "Purity",
               "Joy", "Ian", "Collins", "Dennis", "Victor", "Kelvin", "Felix", "Edwin", "Hassan", "Abdi",
               "Otieno", "Kiprono", "Mutua", "Kariuki", "Njoroge", "Wekesa", "Barasa", "Omari", "Allan", "Brian", "Eric"]
LAST_NAMES = ["Kamau", "Mwangi", "Odhiambo", "Ochieng", "Kiptoo", "Rotich", "Chege", "Gitau", "Muthoni", "Wafula",
              "Simiyu", "Onyango", "Owino", "Nyongesa", "Korir", "Langat", "Kiplagat", "Mutiso", "Musyoka", "Kilonzo",
              "Ndirangu", "Macharia", "Kinyua", "Omondi", "Okoth", "Achola", "Mohamed", "Juma", "Mwende", "Nduta"]
DIRECTORY = {"amina.wanjiru", "brian.otieno", "faith.chebet", "kevin.mwangi", "grace.akinyi", "george.omondi",
             "mercy.njeri", "samuel.ouma", "joseph.kamau", "lucy.wambui", "peter.ndungu", "esther.atieno",
             "tom.kibet", "ruth.nyambura", "secadmin"}


def load_env():
    env = {}
    p = ROOT / "keycloak" / ".env"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    return env


# ------------------------------------------------------------------ TOTP (RFC 6238)
def totp(secret: bytes, counter: int) -> str:
    h = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


class Phone:
    """The victim's authenticator app. Never reuses a time step (Keycloak rejects reuse)."""

    def __init__(self, secret: bytes):
        self.secret, self.last = secret, -10

    def code(self) -> str:
        while True:
            now = int(time.time() // 30)        # the realm accepts the current code only
            if now > self.last:
                self.last = now
                return totp(self.secret, now)
            time.sleep(1)


# ------------------------------------------------------------------ HTTP browser
class _AnySecure(http.cookiejar.DefaultCookiePolicy):
    # The lab presents itself as https://sso.unilab.test (X-Forwarded-Proto), so Keycloak sets
    # Secure cookies; we talk to it over http://127.0.0.1:8080 on this computer.
    def return_ok_secure(self, cookie, request):
        return True


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    """One browser profile: its own cookies (device cookie included), User-Agent and network."""

    def __init__(self, base: str, ua: str, ip: str):
        self.base, self.ua, self.ip = base.rstrip("/"), ua, ip
        self.jar = http.cookiejar.CookieJar(_AnySecure())
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect())

    def _local(self, url: str) -> str:
        url = html.unescape(url)
        if url.startswith(PUBLIC_SSO):
            return self.base + url[len(PUBLIC_SSO):]
        return url if url.startswith("http") else self.base + url

    def request(self, url, data=None):
        req = urllib.request.Request(self._local(url), data=urllib.parse.urlencode(data).encode() if data else None)
        req.add_header("User-Agent", self.ua)
        req.add_header("X-Forwarded-For", self.ip)
        req.add_header("X-Forwarded-Proto", "https")
        req.add_header("X-Forwarded-Host", "sso.unilab.test")
        req.add_header("X-Forwarded-Port", "443")
        try:
            with self.op.open(req, timeout=30) as r:
                return r.status, r.headers.get("Location"), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Location"), e.read().decode("utf-8", "replace")

    def follow(self, status, loc, body):
        while status in (301, 302, 303) and loc and not loc.startswith(REDIRECT):
            status, loc, body = self.request(loc)
        return status, loc, body


def form(body: str):
    m = re.search(r'<form[^>]*action="([^"]+)"[^>]*>(.*?)</form>', body, re.S)
    if not m:
        return None, {}
    fields = {}
    for tag in re.findall(r"<input[^>]*>", m.group(2)):
        n = re.search(r'name="([^"]+)"', tag)
        v = re.search(r'value="([^"]*)"', tag)
        if n and 'type="submit"' not in tag:
            fields[n.group(1)] = html.unescape(v.group(1)) if v else ""
    return m.group(1), fields


def sign_in(browser: Browser, username: str, password: str, phone: Phone | None, enrol: dict | None = None) -> dict:
    """One complete sign-in, then sign out (session cookies dropped, device cookie kept)."""
    try:
        return _sign_in(browser, username, password, phone, enrol)
    finally:
        for c in list(browser.jar):
            if c.name != "ADAPTIVE_MFA_DEVICE":
                browser.jar.clear(c.domain, c.path, c.name)


def _sign_in(browser, username, password, phone, enrol):
    q = urllib.parse.urlencode({"client_id": CLIENT, "response_type": "code", "scope": "openid",
                                "redirect_uri": REDIRECT, "state": secrets.token_hex(8)})
    status, loc, body = browser.follow(*browser.request(f"/realms/{REALM}/protocol/openid-connect/auth?{q}"))
    action, fields = form(body)
    fields.update(username=username, password=password)
    status, loc, body = browser.follow(*browser.request(action, fields))
    asked = []
    for _ in range(6):
        if status in (301, 302, 303) and loc and loc.startswith(REDIRECT):
            return {"outcome": "granted", "asked": "+".join(asked) or "password only"}
        if status == 403 or "Sign-in blocked" in body or "not set up on this account" in body:
            return {"outcome": "denied", "asked": "+".join(asked) or "password"}
        action, fields = form(body)
        if "totpSecret" in fields:                      # first sign-in: set up the authenticator app
            secret = fields["totpSecret"].encode()
            if enrol is not None:
                enrol["phone"] = phone = Phone(secret)
            fields.update(totp=phone.code(), userLabel="lab phone")
            asked.append("OTP set-up")
        elif "otp" in fields:
            if phone is None:                          # attacker without the victim's phone
                fields["otp"] = f"{secrets.randbelow(1_000_000):06d}"
                status, loc, body = browser.follow(*browser.request(action, fields))
                return {"outcome": "failed_mfa", "asked": "+".join(asked + ["OTP"])}
            fields["otp"] = phone.code()
            asked.append("OTP")
        elif "password" in fields:
            return {"outcome": "rejected_password", "asked": "password"}
        else:
            return {"outcome": f"unexpected page ({status})", "asked": "+".join(asked)}
        status, loc, body = browser.follow(*browser.request(action, fields))
    return {"outcome": "unexpected loop", "asked": "+".join(asked)}


# ------------------------------------------------------------------ admin + risk API
FWD = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "sso.unilab.test", "X-Forwarded-Port": "443"}


class Admin:
    def __init__(self, base, pw):
        self.base, self.pw, self.token = base, pw, None

    def call(self, method, path, body=None, retry=True):
        if self.token is None:
            data = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                           "username": "admin", "password": self.pw}).encode()
            treq = urllib.request.Request(f"{self.base}/realms/master/protocol/openid-connect/token", data)
            for k, v in FWD.items():
                treq.add_header(k, v)
            with urllib.request.urlopen(treq) as r:
                self.token = json.load(r)["access_token"]
        req = urllib.request.Request(self.base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Content-Type", "application/json")
        for k, v in FWD.items():   # Keycloak serves the admin API only on its public hostname
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            if e.code == 401 and retry:
                self.token = None
                return self.call(method, path, body, False)
            raise


def pick_people(n, adm, risk_url, risk_auth):
    """n fictional students whose usernames are free in Keycloak and have no risk history
    (a reused name would inherit an earlier run's sign-ins and change the scores)."""
    rng = secrets.SystemRandom()
    people, seen = [], set(DIRECTORY)
    pairs = [(f, l) for f in FIRST_NAMES for l in LAST_NAMES]
    rng.shuffle(pairs)
    for first, last in pairs:
        user = f"{first}.{last}".lower()
        if user in seen:
            continue
        seen.add(user)
        if adm.call("GET", f"/admin/realms/{REALM}/users?" + urllib.parse.urlencode({"username": user, "exact": "true"})):
            continue
        if last_decision(risk_url, risk_auth, user):
            continue
        people.append((user, first, last))
        if len(people) == n:
            return people
    raise RuntimeError("ran out of unused names; add more to FIRST_NAMES / LAST_NAMES")


def last_decision(risk_url, auth, username):
    req = urllib.request.Request(f"{risk_url}/api/decisions?" + urllib.parse.urlencode({"username": username, "limit": 1}))
    req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    with urllib.request.urlopen(req, timeout=10) as r:
        rows = json.load(r)["decisions"]
    return rows[0] if rows else {}


# ------------------------------------------------------------------ scenarios
HOME = "198.18.{n}.{h}"         # Nairobi home broadband (each victim on their own home line)
SCENARIOS = [
    # key, label, kind, attacker network (None = victim's home network), browser, expected
    ("control_home", "Legitimate: usual laptop at home", "legit", None, "victim", "password only"),
    ("control_cleared", "Legitimate: cleared cookies at home", "legit", None, "victim-new", "password only"),
    ("control_domestic", "Legitimate: usual laptop, trip to Mombasa", "legit", "198.18.{m}.{h}", "victim", "password only"),
    ("stolen_local", "Stolen password used in the same city (mobile network)", "attack", "100.76.{k}.{h}", "attacker", "OTP"),
    ("stolen_guessing", "Stolen password after 2 wrong guesses, from Mombasa", "attack", "100.104.{k}.{h}", "attacker", "strong MFA (OTP)"),
    ("stolen_foreign", "Stolen password used from abroad (Lagos)", "attack", "198.19.{n}.{h}", "attacker", "blocked or OTP"),
    ("stuffing_malicious", "Credential stuffing from a known-bad network", "attack", "198.51.100.{hk}", "attacker", "blocked"),
    ("tor", "Sign-in through Tor", "attack", "203.0.113.{hk}", "attacker", "blocked"),
    ("spraying", "Password spraying from a hosting provider", "attack", "198.19.161.{h}", "attacker", "blocked"),
    ("mimicking", "Context mimicking: home network, same browser, new device", "attack", None, "attacker-mimic", "gets in (known gap)"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keycloak", default="http://127.0.0.1:8080")
    ap.add_argument("--risk", default="http://127.0.0.1:8090")
    ap.add_argument("--per-scenario", type=int, default=3)
    ap.add_argument("--out", default=str(ROOT / "results"))
    ap.add_argument("--keep-users", action="store_true", help="do not delete the test accounts afterwards")
    a = ap.parse_args()
    env = load_env()
    adm = Admin(a.keycloak, env["KC_ADMIN_PASSWORD"])
    risk_auth = f"{env['DASHBOARD_USER']}:{env['DASHBOARD_PASSWORD']}"
    run = format(int(time.time()) % 46656, "x")          # short run id, keeps usernames unique
    password = "Lt-" + secrets.token_urlsafe(12)        # shared by this run's test accounts only

    keys = [key for key, *_ in SCENARIOS for _ in range(5 if key == "spraying" else a.per_scenario)]
    people = pick_people(len(keys), adm, a.risk, risk_auth)
    rng = secrets.SystemRandom()
    h = rng.randrange(2, 250)      # fresh host addresses each run, so failures from an earlier run's
    ipv = lambda k: {"k": k, "h": h, "hk": (h + k) % 250 + 2, "n": 40 + k, "m": 140 + k}   # IPs add no points
    victims = []                                         # (username, scenario, k)
    own_ua = {}                                          # each person's own laptop / phone browser
    for k, (key, (user, first, last)) in enumerate(zip(keys, people), start=1):
        victims.append((user, key, k))
        own_ua[user] = rng.choice(UA_VICTIMS)
    print(f"run {run}: creating {len(victims)} test accounts")
    for (user, _, _), (_, first, last) in zip(victims, people):
        adm.call("POST", f"/admin/realms/{REALM}/users", {
            "username": user, "enabled": True, "emailVerified": True, "firstName": first, "lastName": last,
            "email": f"{user}@students.unilab.test", "requiredActions": ["CONFIGURE_TOTP"],
            "credentials": [{"type": "password", "value": password, "temporary": False}]})

    rows = []
    try:
        laptops, phones = {}, {}
        print("building normal history (5 sign-ins from home each)")
        for user, key, k in victims:
            laptops[user] = Browser(a.keycloak, own_ua[user], HOME.format(**ipv(k)))
            enrol = {}
            for n in range(5):
                r = sign_in(laptops[user], user, password, phones.get(user), enrol if n == 0 else None)
                if n == 0:
                    phones[user] = enrol.get("phone")
                if r["outcome"] != "granted":
                    raise RuntimeError(f"baseline sign-in failed for {user}: {r}")
        print("history ready; running scenarios")

        for key, label, kind, net, who, expected in SCENARIOS:
            group = [(u, k) for u, s, k in victims if s == key]
            if key == "spraying":
                ip = net.format(**ipv(0))
                spray = Browser(a.keycloak, rng.choice(UA_ATTACKERS), ip)
                for u, _ in group:                     # round 1: a common password on every account
                    sign_in(spray, u, "Spring2026!", None)
            for u, k in group:
                ip = net.format(**ipv(k)) if net else HOME.format(**ipv(k))
                if who == "victim":
                    b, b.ip = laptops[u], ip
                elif who == "victim-new":
                    b = Browser(a.keycloak, own_ua[u], ip)
                elif who == "attacker-mimic":
                    b = Browser(a.keycloak, own_ua[u], ip)   # copies the victim's browser and network
                else:
                    b = spray if key == "spraying" else Browser(a.keycloak, rng.choice(UA_ATTACKERS), ip)
                if key == "stolen_guessing":
                    for guess in ("Password1!", "Welcome2026"):
                        sign_in(b, u, guess, None)
                        time.sleep(2)   # typing pace; faster tries trip Keycloak's quick-login lock
                r = sign_in(b, u, password, phones[u] if kind == "legit" else None)
                d = last_decision(a.risk, risk_auth, u)
                rows.append({"scenario": key, "label": label, "kind": kind, "username": u, "ip": ip,
                             "score": d.get("score"), "level": d.get("level"), "action": d.get("action"),
                             "asked": r["asked"], "outcome": r["outcome"], "expected": expected,
                             "reasons": d.get("reasons", "")})
                print(f"  {key:18s} {u:22s} {ip:16s} score={d.get('score')!s:5s} {d.get('level')!s:6s} "
                      f"{d.get('action')!s:10s} -> {r['outcome']}")
                if laptops.get(u) is b:
                    b.ip = HOME.format(**ipv(k))
    finally:
        if not a.keep_users:
            for user, _, _ in victims:
                found = adm.call("GET", f"/admin/realms/{REALM}/users?" + urllib.parse.urlencode({"username": user, "exact": "true"}))
                for f in found or []:
                    adm.call("DELETE", f"/admin/realms/{REALM}/users/{f['id']}")
            print("test accounts deleted from Keycloak (history kept in the risk engine)")

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "live_attack.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    write_report(out / "live_attack_report.md", rows, run)


def write_report(path, rows, run):
    L = ["# Live attack test through the Keycloak lab", "",
         f"Run {run}, {time.strftime('%Y-%m-%d %H:%M')}. Every attempt went through the real sign-in path: "
         "Keycloak login page -> risk plug-in -> risk engine -> OTP form / block -> event listener. "
         "Each test account first built a normal history (5 sign-ins from a Nairobi home network on its own "
         "laptop browser). Attackers had the correct password but not the victim's phone.", "",
         "## Summary by scenario", "",
         "| Scenario | Attempts | Score range | Decisions | Outcome | Expected |", "|---|---|---|---|---|---|"]
    by = {}
    for r in rows:
        by.setdefault(r["label"], []).append(r)
    for label, rs in by.items():
        scores = [float(r["score"]) for r in rs if r["score"] not in (None, "")]
        rng = f"{min(scores):g}-{max(scores):g}" if scores else "n/a"
        acts = ", ".join(f"{a} x{sum(1 for r in rs if r['action'] == a)}" for a in dict.fromkeys(r["action"] for r in rs))
        outs = ", ".join(f"{o} x{sum(1 for r in rs if r['outcome'] == o)}" for o in dict.fromkeys(r["outcome"] for r in rs))
        L.append(f"| {label} | {len(rs)} | {rng} | {acts} | {outs} | {rs[0]['expected']} |")
    att = [r for r in rows if r["kind"] == "attack"]
    leg = [r for r in rows if r["kind"] == "legit"]
    core = [r for r in att if r["scenario"] != "mimicking"]
    L += ["", f"Attacks granted: {sum(r['outcome'] == 'granted' for r in core)} of {len(core)} "
          f"(excluding context mimicking); context mimicking granted: "
          f"{sum(r['outcome'] == 'granted' for r in att if r['scenario'] == 'mimicking')} of "
          f"{sum(1 for r in att if r['scenario'] == 'mimicking')}. "
          f"Legitimate sign-ins granted: {sum(r['outcome'] == 'granted' for r in leg)} of {len(leg)}, "
          f"asked for a code: {sum('OTP' in r['asked'] for r in leg)}.", "",
          "## Every attempt", "", "| Scenario | Account | Network | Score | Level | Action | Asked | Outcome | Reasons |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['scenario']} | {r['username']} | {r['ip']} | {r['score']} | {r['level']} | {r['action']} | "
                 f"{r['asked']} | {r['outcome']} | {str(r['reasons']).replace('|', '/')} |")
    path.write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
