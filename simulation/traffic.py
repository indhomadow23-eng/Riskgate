"""Generation of test users, baseline history, legitimate traffic and attacks.

Implements the sampling plan of Section 3.4.4:
  * 50 synthetic accounts, each with 20 baseline logins;
  * ~1,000 legitimate logins (80% usual context, 20% realistic change);
  * ~1,000 attack attempts, 200 per scenario: credential stuffing,
    password spraying, stolen credentials from an unusual context,
    impossible travel and MFA fatigue;
  * a supplementary 200-attempt "context-mimicking" scenario (an attacker who
    imitates the victim's city, browser and usual hours), used to probe the
    evasion concern raised in Section 2.4.1. It is reported separately.
"""
from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .world import CITIES, FOREIGN, HOME_CITIES, MALICIOUS_CITIES, random_ip
from risk_engine.geo import haversine_km

DAY = 86400.0
T0 = datetime(2026, 3, 2, tzinfo=timezone.utc).timestamp()   # start of experiment window
EXPERIMENT_DAYS = 30
BASELINE_DAYS = 14

BROWSER_OS = [("Chrome", "Windows"), ("Edge", "Windows"), ("Firefox", "Windows"),
              ("Safari", "macOS"), ("Chrome", "macOS"), ("Firefox", "Linux")]
PHONE = [("Chrome", "Android"), ("Safari", "iOS")]
SPRAYED_PASSWORDS = ["Spring2025!", "Welcome123", "Password1", "Summer2025!"]
WEAK_PASSWORD = "Spring2025!"

CORE_SCENARIOS = ["credential_stuffing", "password_spraying", "stolen_credentials",
                  "impossible_travel", "mfa_fatigue"]
SUPPLEMENTARY_SCENARIOS = ["context_mimicking"]


@dataclass
class Device:
    device_id: str
    browser: str
    os: str


@dataclass
class User:
    username: str
    home: int
    devices: list
    start_hour: int
    end_hour: int
    weak: bool = False


@dataclass
class Attempt:
    attempt_id: int
    ts: float
    username: str
    label: str        # legit | attack
    scenario: str
    ip: str
    device_id: str
    browser: str
    os: str
    password_ok: bool
    approve_u: float = 1.0     # pre-drawn uniform; victim approves push if approve_u < p
    episode: int = -1
    city: int = 0


def _dev(rng, pool) -> Device:
    b, o = rng.choice(pool)
    return Device(uuid.UUID(int=rng.getrandbits(128)).hex, b, o)


def make_users(rng: random.Random, n: int = 50, n_weak: int = 4) -> list[User]:
    users = []
    for i in range(n):
        users.append(User(
            username=f"user{i + 1:02d}",
            home=rng.choice(HOME_CITIES),
            devices=[_dev(rng, BROWSER_OS), _dev(rng, PHONE)],
            start_hour=rng.randint(7, 9),
            end_hour=rng.randint(17, 21),
        ))
    for u in rng.sample(users, n_weak):
        u.weak = True
    return users


def _ts(day: float, local_h: float, city: int) -> float:
    tz = CITIES[city][4]
    return T0 + day * DAY + (local_h - tz) * 3600.0


def _usual_ts(rng, u: User, day: int, city: int) -> float:
    h = rng.uniform(u.start_hour, u.end_hour)
    return _ts(day, h, city)


def baseline(rng: random.Random, users: list[User], per_user: int = 20) -> list[Attempt]:
    out = []
    for u in users:
        days = sorted(rng.uniform(-BASELINE_DAYS, -0.5) for _ in range(per_user))
        for d in days:
            dev = rng.choice(u.devices)
            cat = rng.choices(["residential", "mobile", "corporate"], [0.6, 0.25, 0.15])[0]
            ts = _usual_ts(rng, u, int(d) - (1 if d < 0 else 0), u.home)
            out.append(Attempt(-1, ts, u.username, "legit", "baseline",
                               random_ip(rng, u.home, cat), dev.device_id, dev.browser, dev.os,
                               True, city=u.home))
    return sorted(out, key=lambda a: a.ts)


def _travel_hours(c1: int, c2: int) -> float:
    a, b = CITIES[c1], CITIES[c2]
    return haversine_km(a[2], a[3], b[2], b[3]) / 700.0


def legit_traffic(rng: random.Random, users: list[User], n: int = 1000) -> list[Attempt]:
    n_change = n // 5
    per = n_change // 5
    kinds = (["usual"] * (n - n_change) + ["cleared_cookies"] * per + ["new_device"] * per +
             ["domestic_travel"] * per + ["international_travel"] * per + ["vpn"] * per)
    rng.shuffle(kinds)
    by_user: dict[str, list] = {u.username: [] for u in users}
    for k in kinds:
        by_user[rng.choice(users).username].append(k)
    umap = {u.username: u for u in users}
    out: list[Attempt] = []
    for name, ks in by_user.items():
        u = umap[name]
        days = sorted(rng.randint(0, EXPERIMENT_DAYS - 1) for _ in ks)
        prev_ts, prev_city = T0 - DAY, u.home
        for k, day in zip(ks, days):
            dev = rng.choice(u.devices)
            city, cat = u.home, rng.choices(["residential", "mobile", "corporate"], [0.6, 0.25, 0.15])[0]
            browser, os_, did = dev.browser, dev.os, dev.device_id
            if k == "cleared_cookies":
                did = uuid.UUID(int=rng.getrandbits(128)).hex
            elif k == "new_device":
                nd = _dev(rng, BROWSER_OS + PHONE)
                did, browser, os_ = nd.device_id, nd.browser, nd.os
                u.devices.append(Device(did, browser, os_))   # becomes one of the user's devices
            elif k == "domestic_travel":
                city = rng.choice([c for c in HOME_CITIES if c != u.home])
                cat = rng.choice(["residential", "mobile"])
            elif k == "international_travel":
                city = rng.choice(FOREIGN)
                cat = rng.choice(["residential", "mobile"])
            elif k == "vpn":
                cat = "hosting"
                city = rng.choice(FOREIGN)   # VPN exit node abroad
            ts = _usual_ts(rng, u, day, city)
            if rng.random() < 0.10:   # occasional out-of-hours work
                ts = _ts(day, rng.uniform(0, 24), city)
            if k != "vpn":  # a real journey needs time; VPN exits do not
                ts = max(ts, prev_ts + (_travel_hours(prev_city, city) + 1) * 3600.0)
            else:
                ts = max(ts, prev_ts + 600)
            ip = random_ip(rng, city, cat)
            if rng.random() < 0.05:   # mistyped password first
                out.append(Attempt(0, ts - 20, name, "legit", "legit_typo", ip, did, browser, os_, False, city=city))
            out.append(Attempt(0, ts, name, "legit", k, ip, did, browser, os_, True, city=city))
            prev_ts = ts
            prev_city = city if k != "vpn" else prev_city
    return out


def attacks(rng: random.Random, users: list[User], legit: list[Attempt],
            per_scenario: int = 200, supplementary: bool = True) -> list[Attempt]:
    out: list[Attempt] = []
    umap = {u.username: u for u in users}

    def new_dev():
        return _dev(rng, BROWSER_OS + PHONE)

    # 1. Credential stuffing: 4 bursts, leaked pairs (20% valid), botnet + malicious IPs.
    for b in range(4):
        start = T0 + rng.uniform(1, EXPERIMENT_DAYS - 1) * DAY
        for i in range(per_scenario // 4):
            u = rng.choice(users)
            if rng.random() < 0.4:
                city = rng.choice(MALICIOUS_CITIES)
                ip = random_ip(rng, city, "malicious")
            else:
                city = rng.choice(FOREIGN)
                ip = random_ip(rng, city, "residential")
            d = new_dev()
            out.append(Attempt(0, start + i * rng.uniform(20, 90), u.username, "attack",
                               "credential_stuffing", ip, d.device_id, d.browser, d.os,
                               rng.random() < 0.20, city=city))

    # 2. Password spraying: 2 campaigns x 2 rounds x 50 accounts, from 2 hosting IPs.
    rounds = [["Spring2025!", "Welcome123"], ["Password1", "Spring2025!"]]
    for camp in range(2):
        city = rng.choice(FOREIGN)
        ips = [random_ip(rng, city, "hosting") for _ in range(2)]
        d = new_dev()
        start = T0 + rng.uniform(1, EXPERIMENT_DAYS - 2) * DAY
        n = 0
        for r, pw in enumerate(rounds[camp]):
            for j, u in enumerate(users):
                if n >= per_scenario // 2:
                    break
                ts = start + r * 3600 + j * 30
                ok = u.weak and pw == WEAK_PASSWORD
                out.append(Attempt(0, ts, u.username, "attack", "password_spraying",
                                   ips[j % 2], d.device_id, d.browser, d.os, ok, city=city))
                n += 1

    # 3. Stolen credentials from an unusual context (correct password).
    for _ in range(per_scenario):
        u = rng.choice(users)
        cat = rng.choices(["residential", "hosting", "tor"], [0.5, 0.3, 0.2])[0]
        city = rng.choice(FOREIGN) if cat != "tor" else 8
        d = new_dev()
        ts = T0 + rng.uniform(0, EXPERIMENT_DAYS) * DAY
        out.append(Attempt(0, ts, u.username, "attack", "stolen_credentials",
                           random_ip(rng, city, cat), d.device_id, d.browser, d.os, True, city=city))

    # 4. Impossible travel: shortly after a genuine home login, from far away,
    #    spoofing the victim's browser/OS.
    home_logins = [a for a in legit if a.scenario == "usual" and a.password_ok]
    for _ in range(per_scenario):
        v = rng.choice(home_logins)
        far = [c for c in FOREIGN if haversine_km(CITIES[v.city][2], CITIES[v.city][3],
                                                  CITIES[c][2], CITIES[c][3]) > 2000]
        city = rng.choice(far)
        ts = v.ts + rng.uniform(5, 90) * 60
        out.append(Attempt(0, ts, v.username, "attack", "impossible_travel",
                           random_ip(rng, city, "residential"),
                           uuid.UUID(int=rng.getrandbits(128)).hex, v.browser, v.os, True, city=city))

    # 5. MFA fatigue: 20 episodes x 10 login attempts, 2 minutes apart.
    for ep in range(per_scenario // 10):
        u = rng.choice(users)
        cat = rng.choice(["residential", "hosting"])
        city = rng.choice(FOREIGN)
        ip = random_ip(rng, city, cat)
        d = new_dev()
        start = T0 + rng.uniform(0, EXPERIMENT_DAYS) * DAY
        for k in range(10):
            out.append(Attempt(0, start + k * 120, u.username, "attack", "mfa_fatigue",
                               ip, d.device_id, d.browser, d.os, True,
                               approve_u=rng.random(), episode=ep, city=city))

    # 6. Supplementary: context-mimicking attacker (victim's city, browser/OS, hours).
    if supplementary:
        for _ in range(per_scenario):
            u = rng.choice(users)
            dev = rng.choice(u.devices[:2])
            day = rng.randint(0, EXPERIMENT_DAYS - 1)
            out.append(Attempt(0, _usual_ts(rng, u, day, u.home), u.username, "attack",
                               "context_mimicking", random_ip(rng, u.home, "residential"),
                               uuid.UUID(int=rng.getrandbits(128)).hex, dev.browser, dev.os,
                               True, city=u.home))
    return out


def generate(seed: int, supplementary: bool = True):
    """Return (users, baseline_attempts, experiment_attempts) for one run."""
    rng = random.Random(seed)
    users = make_users(rng)
    base = baseline(rng, users)
    legit = legit_traffic(rng, users)
    att = attacks(rng, users, legit, supplementary=supplementary)
    events = sorted(legit + att, key=lambda a: a.ts)
    for i, e in enumerate(events):
        e.attempt_id = i
    return users, base, events
