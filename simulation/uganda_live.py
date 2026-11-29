"""Uganda scenario: real sign-ins and sign-ups through the running Keycloak lab.

Plays Ugandan students and staff (homes in Kampala, Mbarara and Mbale), new users who create an
account, and attackers who hold a victim's password, from Uganda and from abroad (Nigeria, India,
Israel, the Netherlands, Romania, Tor). Every attempt goes through Keycloak's real pages, the risk
plug-in and the risk engine, so the decisions appear on the RiskGate dashboard.

Expected levels (points: new device 25, location 25, failed attempts 25, unfamiliar IP 15, time 10):
  LOW       usual laptop at home; campus Wi-Fi; a trip to another Ugandan city on the own laptop
  MEDIUM    legitimate user on a new phone / new laptop (one-time code, passes); a new user on a
            second device; an attacker in the same city (stopped at the code)
  HIGH      attacker in Mbale after wrong guesses; attackers abroad against a brand-new account
            (strong MFA: a code only the victim's authenticator gives, attacker fails)
  CRITICAL  attackers in Lagos, Mumbai, Tel Aviv, Amsterdam minutes after the victim signed in
            in Uganda (impossible travel -> blocked); known-bad network (Bucharest); Tor
Sign-ups: home / mobile network approved; VPN (Amsterdam) waits for an administrator; Tor and
known-bad networks refused.

Networks come from risk_engine/geo_local.csv (reserved test ranges). Accounts get a random
password that is never printed. Established test accounts are deleted from Keycloak afterwards
(their history stays on the dashboard); self-registered accounts are kept so the Registrations
page shows them. Writes results/uganda_live.csv and results/uganda_live_report.md.

Run with the lab started:   python -m simulation.uganda_live
"""
from __future__ import annotations

import argparse
import csv
import random
import re
import secrets
import time
import urllib.parse
from pathlib import Path

from simulation.live_attack import (Admin, Browser, Phone, REDIRECT, CLIENT, REALM, form, last_decision,
                                    load_env, sign_in)

ROOT = Path(__file__).resolve().parents[1]

# Browsers and phones common among Ugandan students and staff.
UA = {
    "win_chrome": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "win_edge": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "mac_safari": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "win_firefox": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
}
PHONES = {
    "tecno": "Mozilla/5.0 (Linux; Android 14; TECNO KJ5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.39 Mobile Safari/537.36",
    "infinix": "Mozilla/5.0 (Linux; Android 14; Infinix X6853) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.102 Mobile Safari/537.36",
    "samsung": "Mozilla/5.0 (Linux; Android 14; SM-A155F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.39 Mobile Safari/537.36",
    "itel": "Mozilla/5.0 (Linux; Android 13; itel A666LN) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.6668.100 Mobile Safari/537.36",
    "iphone": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
}
ATTACKER_UA = [
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36 OPR/115.0.0.0",
]

# Fictional people; surnames typical of each home region.
FIRST = ["Brenda", "Joan", "Patience", "Sandra", "Esther", "Shamim", "Sharifah", "Gloria", "Doreen", "Mercy",
         "Ivan", "Ronald", "Isaac", "Denis", "Moses", "Hassan", "Ismail", "Arnold", "Edgar", "Joel", "Allan",
         "Prossy", "Winnie", "Martha", "Rashid", "Emmanuel", "Daniel", "Agnes", "Fiona", "Collins"]
SURNAMES = {
    "Kampala": ["Nakato", "Namubiru", "Nansubuga", "Ssemwanga", "Kato", "Wasswa", "Mukasa", "Kintu", "Lubega",
                "Kiggundu", "Nsubuga", "Mutebi", "Nalwoga", "Wamala", "Ssali", "Nakimuli"],
    "Mbarara": ["Atuhaire", "Kyomuhendo", "Ayebare", "Asiimwe", "Mugisha", "Tumusiime", "Byaruhanga",
                "Ainembabazi", "Twinomujuni", "Tumwesigye", "Ahimbisibwe", "Natukunda", "Kamugisha"],
    "Mbale": ["Wanyama", "Masaba", "Wabwire", "Namono", "Nambozo", "Mafabi", "Gidudu", "Khaukha", "Wamboga",
              "Nabukwasi", "Wamalwa", "Nandutu"],
}

# Networks (risk_engine/geo_local.csv). {x} = per-person host part, keeps every person on their own line.
NET = {
    "kampala_home": "198.18.{a}.{b}", "kampala_mobile": "198.18.{m}.{b}", "kampala_campus": "198.18.249.{c}",
    "mbarara_home": "198.18.241.{c}", "mbale_home": "198.18.245.{c}", "mbale_mobile": "198.18.253.{c}",
    "lagos": "198.19.{l}.{b}", "mumbai_dc": "198.19.200.{c}", "mumbai_home": "198.19.201.{c}",
    "telaviv_dc": "198.19.210.{c}", "amsterdam_vpn": "198.19.220.{c}", "bucharest_bad": "198.19.230.{c}",
    "tor": "203.0.113.{c}",
}
HOME_NET = {"Kampala": "kampala_home", "Mbarara": "mbarara_home", "Mbale": "mbale_home"}

# key, label, kind, home city, who signs in, network, own device?, wrong guesses first, expected
CASES = [
    ("home", "Legitimate: usual laptop at home", "legit", "Kampala", "user", None, "laptop", 0, "LOW, password only"),
    ("home_mbarara", "Legitimate: usual laptop at home in Mbarara", "legit", "Mbarara", "user", None, "laptop", 0, "LOW, password only"),
    ("campus", "Legitimate: usual laptop on campus Wi-Fi in Kampala", "legit", "Kampala", "user", "kampala_campus", "laptop", 0, "LOW, password only"),
    ("trip_mbarara", "Legitimate: trip from Kampala to Mbarara, own laptop", "legit", "Kampala", "user", "mbarara_home", "laptop", 0, "LOW, password only"),
    ("new_phone", "Legitimate: new phone on the mobile network in Kampala", "legit", "Kampala", "user", "kampala_mobile", "new_phone", 0, "MEDIUM, one-time code"),
    ("new_laptop_trip", "Legitimate: Mbale student with a new laptop, visiting Kampala", "legit", "Mbale", "user", "kampala_home", "new_laptop", 0, "MEDIUM, one-time code"),
    ("stolen_kampala", "Attack: stolen password used in Kampala (attacker's phone)", "attack", "Kampala", "attacker", "kampala_mobile", "attacker", 0, "MEDIUM, stopped at code"),
    ("stolen_mbale", "Attack: stolen password from Mbale after 2 wrong guesses", "attack", "Kampala", "attacker", "mbale_mobile", "attacker", 2, "HIGH, stopped at strong MFA"),
    ("lagos", "Attack: stolen password used from Lagos, Nigeria", "attack", "Kampala", "attacker", "lagos", "attacker", 0, "CRITICAL, blocked"),
    ("mumbai", "Attack: stolen password from a Mumbai data centre, India", "attack", "Mbarara", "attacker", "mumbai_dc", "attacker", 0, "CRITICAL, blocked"),
    ("telaviv", "Attack: stolen password from a Tel Aviv server, Israel", "attack", "Kampala", "attacker", "telaviv_dc", "attacker", 0, "CRITICAL, blocked"),
    ("amsterdam", "Attack: stolen password through a VPN in Amsterdam, Netherlands", "attack", "Mbale", "attacker", "amsterdam_vpn", "attacker", 0, "CRITICAL, blocked"),
    ("bucharest", "Attack: credential stuffing from a known-bad network in Bucharest, Romania", "attack", "Kampala", "attacker", "bucharest_bad", "attacker", 0, "CRITICAL, blocked"),
    ("tor", "Attack: sign-in through Tor", "attack", "Mbarara", "attacker", "tor", "attacker", 0, "CRITICAL, blocked"),
    ("mimicking", "Attack: context mimicking (victim's home network and browser type, new device)", "attack", "Kampala", "attacker", None, "mimic", 0, "LOW, gets in (known gap)"),
]
# Sign-ups: key, label, home city, network, device, expected registration status
SIGNUPS = [
    ("signup_kampala", "New user: sign-up from home broadband in Kampala", "Kampala", "kampala_home", "win_chrome", "approved"),
    ("signup_mbale", "New user: sign-up from the mobile network in Mbale", "Mbale", "mbale_mobile", "tecno", "approved"),
    ("signup_vpn", "New user: sign-up through a VPN in Amsterdam", "Mbarara", "amsterdam_vpn", "win_edge", "pending"),
    ("signup_tor", "Sign-up through Tor", "Kampala", "tor", "win_firefox", "blocked"),
    ("signup_bad", "Sign-up from a known-bad network in Bucharest", "Mbale", "bucharest_bad", "infinix", "blocked"),
]


def register(b: Browser, user, first, last, email, password):
    """Self-registration on Keycloak's 'Create account' page; first sign-in included when approved."""
    q = urllib.parse.urlencode({"client_id": CLIENT, "response_type": "code", "scope": "openid",
                                "redirect_uri": REDIRECT, "state": secrets.token_hex(8)})
    status, loc, body = b.follow(*b.request(f"/realms/{REALM}/protocol/openid-connect/registrations?{q}"))
    action, fields = form(body)
    if not action:
        return {"status": f"no form ({status})", "phone": None}
    fields.update({"username": user, "email": email, "firstName": first, "lastName": last,
                   "password": password, "password-confirm": password})
    status, loc, body = b.follow(*b.request(action, fields))
    phone = None
    for _ in range(4):
        if status in (301, 302, 303) and loc and loc.startswith(REDIRECT):
            return {"status": "approved", "phone": phone}
        if "waiting for approval" in body:
            return {"status": "pending", "phone": phone}
        if "registration was refused" in body:
            return {"status": "blocked", "phone": phone}
        action, fields = form(body)
        if "totpSecret" in fields:
            phone = Phone(fields["totpSecret"].encode())
            fields.update(totp=phone.code(), userLabel="phone")
        else:
            err = re.search(r'class="[^"]*(?:alert|error|kc-feedback-text)[^"]*"[^>]*>(.*?)<', body, re.S)
            return {"status": "unexpected: " + (err.group(1).strip()[:80] if err else f"HTTP {status}"), "phone": phone}
        status, loc, body = b.follow(*b.request(action, fields))
    return {"status": "unexpected loop", "phone": phone}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keycloak", default="http://127.0.0.1:8080")
    ap.add_argument("--risk", default="http://127.0.0.1:8090")
    ap.add_argument("--per-case", type=int, default=2)
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    env = load_env()
    adm = Admin(a.keycloak, env["KC_ADMIN_PASSWORD"])
    auth = f"{env['DASHBOARD_USER']}:{env['DASHBOARD_PASSWORD']}"
    rng = random.Random(secrets.randbits(32))
    password = "Ug-" + secrets.token_urlsafe(12)
    used: set[str] = set()

    def person(city):
        while True:
            first, last = rng.choice(FIRST), rng.choice(SURNAMES[city])
            user = f"{first}.{last}".lower()
            if user in used:
                continue
            used.add(user)
            q = urllib.parse.urlencode({"username": user, "exact": "true"})
            if adm.call("GET", f"/admin/realms/{REALM}/users?{q}") or last_decision(a.risk, auth, user):
                continue
            return user, first, last

    base = rng.randrange(0, 150)
    counter = iter(range(1, 10_000))

    def ip(net_key, n):
        x = base + n
        return NET[net_key].format(a=208 + x % 16, m=224 + x % 16, b=10 + (x * 7) % 240, c=2 + x % 250,
                                   l=1 + x % 120)

    rows, created = [], []

    def record(key, label, kind, user, addr, asked, outcome, expected, status=""):
        d = last_decision(a.risk, auth, user) if kind != "signup" else {}
        row = {"case": key, "label": label, "kind": kind, "username": user, "ip": addr,
               "score": d.get("score", ""), "level": d.get("level", ""), "action": d.get("action", ""),
               "asked": asked, "outcome": outcome or status, "expected": expected,
               "reasons": d.get("reasons", "")}
        rows.append(row)
        print(f"  {key:16s} {user:24s} {addr:15s} {str(row['score']):5s} {row['level']:8s} "
              f"{row['action']:10s} -> {row['outcome']}")

    try:
        # ---------------------------------------------------------------- sign-ups (new users)
        print("new users: creating accounts on the 'Create account' page")
        newcomers = {}
        for key, label, city, net, dev, expected in SIGNUPS:
            user, first, last = person(city)
            n = next(counter)
            ua = UA.get(dev) or PHONES[dev]
            b = Browser(a.keycloak, ua, ip(net, n))
            r = register(b, user, first, last, f"{user}@students.unilab.test", password)
            rows.append({"case": key, "label": label, "kind": "signup", "username": user, "ip": b.ip,
                         "score": "", "level": "", "action": "registration", "asked": "",
                         "outcome": r["status"], "expected": expected, "reasons": ""})
            print(f"  {key:16s} {user:24s} {b.ip:15s} registration -> {r['status']}")
            if r["status"] == "approved":
                newcomers[key] = (user, b, r["phone"], city, n)

        # ---------------------------------------------------------------- established users
        people = []          # (case, user, city, n)
        for case in CASES:
            for _ in range(a.per_case):
                user, first, last = person(case[3])
                people.append((case, user, first, last, next(counter)))
        extra_spray = []     # spraying targets in Mumbai scenario
        print(f"established users: creating {len(people)} accounts with a normal history")
        for case, user, first, last, n in people:
            adm.call("POST", f"/admin/realms/{REALM}/users", {
                "username": user, "enabled": True, "emailVerified": True, "firstName": first, "lastName": last,
                "email": f"{user}@students.unilab.test", "requiredActions": ["CONFIGURE_TOTP"],
                "credentials": [{"type": "password", "value": password, "temporary": False}]})
            created.append(user)
        laptops, phones, own = {}, {}, {}
        for case, user, first, last, n in people:
            own[user] = rng.choice(list(UA.values()))
            laptops[user] = Browser(a.keycloak, own[user], ip(HOME_NET[case[3]], n))
            enrol = {}
            for k in range(5):
                r = sign_in(laptops[user], user, password, phones.get(user), enrol if k == 0 else None)
                if k == 0:
                    phones[user] = enrol.get("phone")
                if r["outcome"] != "granted":
                    raise RuntimeError(f"history sign-in failed for {user}: {r}")
        print("history ready (5 sign-ins from home each); running the cases")

        for key, label, kind, city, who, net, dev, guesses, expected in CASES:
            for case, user, first, last, n in [p for p in people if p[0][0] == key]:
                addr = ip(net, n) if net else ip(HOME_NET[city], n)
                if dev == "laptop":
                    b = laptops[user]
                    b.ip = addr
                elif dev == "new_phone":
                    b = Browser(a.keycloak, rng.choice(list(PHONES.values())), addr)
                elif dev == "new_laptop":
                    b = Browser(a.keycloak, rng.choice([u for u in UA.values() if u != own[user]]), addr)
                elif dev == "mimic":
                    b = Browser(a.keycloak, own[user], addr)
                else:
                    b = Browser(a.keycloak, rng.choice(ATTACKER_UA), addr)
                for g in ["Kampala@2026", "Password123!", "Uganda2026#"][:guesses]:
                    sign_in(b, user, g, None)
                    time.sleep(2)            # typing pace (Keycloak's quick-login lock)
                r = sign_in(b, user, password, phones[user] if kind == "legit" else None)
                record(key, label, kind, user, addr, r["asked"], r["outcome"], expected)
                if dev == "laptop":
                    b.ip = ip(HOME_NET[city], n)

        # ---------------------------------------------------------------- new users, after sign-up
        if "signup_kampala" in newcomers:
            user, lap, phone, city, n = newcomers["signup_kampala"]
            b = Browser(a.keycloak, PHONES["samsung"], ip("kampala_mobile", n))
            r = sign_in(b, user, password, phone)
            record("newuser_phone", "New user: second device (phone, mobile network) right after sign-up",
                   "legit", user, b.ip, r["asked"], r["outcome"], "MEDIUM, one-time code")
            b = Browser(a.keycloak, rng.choice(ATTACKER_UA), ip("telaviv_dc", n))
            for g in ["Kampala@2026", "Password123!"]:
                sign_in(b, user, g, None)
                time.sleep(2)
            r = sign_in(b, user, password, None)
            record("newuser_telaviv", "Attack: new account targeted from Tel Aviv after 2 wrong guesses",
                   "attack", user, b.ip, r["asked"], r["outcome"], "HIGH, stopped at strong MFA")
        if "signup_mbale" in newcomers:
            user, phone_b, phone, city, n = newcomers["signup_mbale"]
            b = Browser(a.keycloak, rng.choice(ATTACKER_UA), ip("lagos", n))
            for g in ["Kampala@2026", "Password123!", "Uganda2026#"]:
                sign_in(b, user, g, None)
                time.sleep(2)
            r = sign_in(b, user, password, None)
            record("newuser_lagos", "Attack: new account targeted from Lagos after 3 wrong guesses",
                   "attack", user, b.ip, r["asked"], r["outcome"], "HIGH, stopped at strong MFA")
    finally:
        for user in created:
            q = urllib.parse.urlencode({"username": user, "exact": "true"})
            for f in adm.call("GET", f"/admin/realms/{REALM}/users?{q}") or []:
                adm.call("DELETE", f"/admin/realms/{REALM}/users/{f['id']}")
        if created:
            print(f"{len(created)} established test accounts deleted from Keycloak (history kept on the dashboard)")

    out = Path(a.out)
    with open(out / "uganda_live.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    write_report(out / "uganda_live_report.md", rows)


def write_report(path, rows):
    L = ["# Uganda scenario: live sign-ins through the Keycloak lab", "",
         f"{time.strftime('%Y-%m-%d %H:%M')}. Ugandan users (homes in Kampala, Mbarara, Mbale) first built a normal "
         "history of 5 sign-ins from home on their own laptop. Attackers had the right password but not the "
         "victim's phone. Every attempt went through Keycloak, the risk plug-in and the risk engine.", "",
         "| Case | Account | Network | Score | Level | Decision | Asked | Outcome | Expected |",
         "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['label']} | {r['username']} | {r['ip']} | {r['score']} | {r['level']} | {r['action']} | "
                 f"{r['asked']} | {r['outcome']} | {r['expected']} |")
    att = [r for r in rows if r["kind"] == "attack"]
    core = [r for r in att if r["case"] != "mimicking"]
    leg = [r for r in rows if r["kind"] == "legit"]
    L += ["", f"Attacks granted: {sum(r['outcome'] == 'granted' for r in core)} of {len(core)} (excluding context "
          f"mimicking: {sum(r['outcome'] == 'granted' for r in att if r['case'] == 'mimicking')} of "
          f"{sum(1 for r in att if r['case'] == 'mimicking')} got in). Legitimate sign-ins granted: "
          f"{sum(r['outcome'] == 'granted' for r in leg)} of {len(leg)}, of which asked for a code: "
          f"{sum('OTP' in r['asked'] for r in leg)}."]
    path.write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
