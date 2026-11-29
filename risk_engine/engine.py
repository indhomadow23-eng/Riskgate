"""Risk scoring and authentication policies.

Risk score:  R = sum_i w_i * s_i,  with s_i in [0, 1] and points w_i summing to 100 (0 <= R <= 100).
Levels:      R < T_low -> LOW,  T_low <= R < T_high -> MEDIUM,
             T_high <= R < block_score -> HIGH,  R >= block_score -> CRITICAL.
Actions:     LOW      -> allow       (password only)
             MEDIUM   -> step_up     (password + one-time code)
             HIGH     -> strong_mfa  (password + strong second factor)
             CRITICAL -> deny        (sign-in blocked). A HIGH login is raised to CRITICAL
                         when it shows a clear sign of attack (malicious / Tor IP,
                         impossible travel); a blocklisted device / IP / user is
                         always CRITICAL.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .config import EngineConfig, SIGNALS
from .geo import GeoInfo, GeoResolver, haversine_km
from .store import EventStore

ALLOW, STEP_UP, STRONG_MFA, DENY = "allow", "step_up", "strong_mfa", "deny"
LOW, MEDIUM, HIGH, CRITICAL = "LOW", "MEDIUM", "HIGH", "CRITICAL"
LEVELS = (LOW, MEDIUM, HIGH, CRITICAL)
COLD_START_GEO = 0.5   # geolocation score while a user has too little history to judge places


@dataclass
class LoginContext:
    username: str
    ip: str
    device_id: str | None = None   # long-lived device cookie set by the IdP
    browser: str | None = None     # browser family, e.g. "Chrome"
    os: str | None = None          # operating system family, e.g. "Windows"

    @classmethod
    def from_dict(cls, d: dict) -> "LoginContext":
        browser, os_ = d.get("browser"), d.get("os")
        if (browser is None or os_ is None) and d.get("user_agent"):
            b, o = parse_user_agent(d["user_agent"])
            browser, os_ = browser or b, os_ or o
        return cls(d["username"], d["ip"], d.get("device_id"), browser, os_)


@dataclass
class Assessment:
    score: float
    level: str
    action: str
    signals: dict = field(default_factory=dict)   # s_i per signal
    reasons: list = field(default_factory=list)   # human-readable explanation
    blocked: bool = False                         # matched the analyst blocklist

    def to_dict(self) -> dict:
        return {"score": round(self.score, 2), "level": self.level, "action": self.action,
                "signals": {k: round(v, 4) for k, v in self.signals.items()},
                "reasons": self.reasons, "blocked": self.blocked}


def parse_user_agent(ua: str) -> tuple[str, str]:
    """Very small UA parser: browser family and OS family only."""
    u = ua.lower()
    if "edg/" in u:
        b = "Edge"
    elif "firefox/" in u:
        b = "Firefox"
    elif "chrome/" in u or "crios/" in u:
        b = "Chrome"
    elif "safari/" in u:
        b = "Safari"
    else:
        b = "Other"
    if "android" in u:
        o = "Android"
    elif "iphone" in u or "ipad" in u:
        o = "iOS"
    elif "windows" in u:
        o = "Windows"
    elif "mac os" in u or "macintosh" in u:
        o = "macOS"
    elif "linux" in u:
        o = "Linux"
    else:
        o = "Other"
    return b, o


def local_hour(ts: float, geo: GeoInfo) -> int:
    return int(((ts / 3600.0) + geo.tz_offset) % 24)


class RiskEngine:
    def __init__(self, config: EngineConfig, store: EventStore, geo: GeoResolver):
        config.validate()
        self.cfg, self.store, self.geo = config, store, geo

    # ------------------------------------------------------------------ signals
    def _ip(self, ctx, g: GeoInfo, now, reasons):
        rep = self.cfg.ip_category_scores.get(g.category, self.cfg.ip_category_scores["unknown"])
        if rep > 0:
            reasons.append(f"IP category '{g.category}'")
        unfamiliar = 0.0
        if not self.store.known_network(ctx.username, g.network, now):
            unfamiliar = self.cfg.ip_unfamiliar
            reasons.append(f"unfamiliar network {g.network}")
        return max(rep, unfamiliar)

    def _geolocation(self, ctx, g: GeoInfo, now, cold, reasons, flags):
        if cold:
            return COLD_START_GEO
        s = 0.0
        places = self.store.known_places(ctx.username, now)
        if (g.country, g.city) not in places:
            if g.country not in {c for c, _ in places}:
                s = self.cfg.geo_new_country
                reasons.append(f"new country {g.country}")
            else:
                s = self.cfg.geo_new_city
                reasons.append(f"new city {g.city}")
        last = self.store.last_success(ctx.username, now)
        if last is not None:
            km = haversine_km(last["lat"], last["lon"], g.lat, g.lon)
            hours = max((now - last["ts"]) / 3600.0, 1e-6)
            if km >= self.cfg.impossible_travel_min_km and km / hours > self.cfg.impossible_travel_kmh:
                s = max(s, self.cfg.geo_impossible_travel)
                if self.cfg.travel_soft_after_vpn and self.geo.lookup(last["ip"]).category == "hosting":
                    # The earlier location was only a VPN / hosting exit: score it, do not block on it.
                    reasons.append(f"impossible travel {km:.0f} km in {hours:.1f} h "
                                   "(previous sign-in via VPN/hosting, not blocked)")
                else:
                    flags["impossible_travel"] = True
                    reasons.append(f"impossible travel {km:.0f} km in {hours:.1f} h")
        return s

    def _device(self, ctx, now, cold, reasons):
        devices = self.store.known_devices(ctx.username, now)
        if ctx.device_id and any(d == ctx.device_id for d, _, _ in devices):
            return self.cfg.device_known
        if any(b == ctx.browser and o == ctx.os for _, b, o in devices):
            reasons.append("new device id, same browser/OS as a known device")
            return self.cfg.device_partial
        reasons.append("unknown device")
        return self.cfg.device_new

    def _time(self, ctx, g, now, reasons):
        if self.store.success_count(ctx.username, now) < self.cfg.min_history_for_time:
            return 0.0
        hours = self.store.usual_hours(ctx.username, now)
        h, tol = local_hour(now, g), self.cfg.hour_tolerance
        near = any(min(abs(h - x), 24 - abs(h - x)) <= tol for x in hours)
        if not near:
            reasons.append(f"unusual hour {h:02d}:00")
            return 1.0
        return 0.0

    def _failures(self, ctx, now, reasons):
        since = now - self.cfg.failure_window_s
        acc = self.store.account_failures(ctx.username, since, now)
        ipn = self.store.ip_failed_accounts(ctx.ip, since, now)
        s = max(min(acc / self.cfg.account_failures_for_max, 1.0),
                min(ipn / self.cfg.ip_accounts_for_max, 1.0))
        if s > 0:
            reasons.append(f"{acc} recent failures on account, {ipn} accounts failed from IP")
        return s

    # ------------------------------------------------------------------ public
    def score(self, ctx: LoginContext, now: float | None = None) -> tuple[float, dict, list]:
        r, s, reasons, _, _ = self._evaluate(ctx, now)
        return r, s, reasons

    def _evaluate(self, ctx, now):
        now = time.time() if now is None else now
        g = self.geo.lookup(ctx.ip)
        cold = self.store.success_count(ctx.username, now) < self.cfg.min_history
        reasons: list[str] = []
        flags: dict = {}
        s = {
            "ip_reputation": self._ip(ctx, g, now, reasons),
            "geolocation": self._geolocation(ctx, g, now, cold, reasons, flags),
            "device": self._device(ctx, now, cold, reasons),
            "time_of_access": self._time(ctx, g, now, reasons),
            "failed_logins": self._failures(ctx, now, reasons),
        }
        r = sum(self.cfg.weights[k] * s[k] for k in SIGNALS)
        return r, s, reasons, g, flags

    def level_for(self, r: float) -> str:
        """Level from the score alone (attack signs and the blocklist can still raise it)."""
        if r >= self.cfg.block_score:
            return CRITICAL
        if r >= self.cfg.high_threshold:
            return HIGH
        if r >= self.cfg.low_threshold:
            return MEDIUM
        return LOW

    def attack_signs(self, r: float, g: GeoInfo, flags: dict) -> list[str]:
        """Clear signs of attack that raise a HIGH login to CRITICAL (blocked)."""
        signs = []
        if g.category in self.cfg.block_ip_categories:
            signs.append(f"{g.category} IP")
        if self.cfg.block_impossible_travel and flags.get("impossible_travel"):
            signs.append("impossible travel")
        if r >= self.cfg.block_score:
            signs.append(f"score >= {self.cfg.block_score:g}")
        return signs

    def assess(self, ctx: LoginContext, now: float | None = None) -> Assessment:
        r, s, reasons, g, flags = self._evaluate(ctx, now)
        block = self.store.find_block(username=ctx.username, ip=ctx.ip, device_id=ctx.device_id)
        if block:
            # Analyst block overrides the score; the signals are kept for investigation.
            why = f"blocked {block['kind']} {block['value']}" + (f": {block['reason']}" if block["reason"] else "")
            return Assessment(100.0, CRITICAL, DENY, s, [why] + reasons, blocked=True)
        level = self.level_for(r)
        if level in (HIGH, CRITICAL):
            signs = self.attack_signs(r, g, flags)
            if signs:
                return Assessment(r, CRITICAL, DENY, s, reasons + ["blocked: " + ", ".join(signs)])
            return Assessment(r, HIGH, STRONG_MFA, s, reasons + ["strong MFA required"])
        if level == LOW and self.cfg.step_up_new_device and s["device"] > 0:
            # Middle-ground policy: a new device alone is enough for a one-time code.
            return Assessment(r, MEDIUM, STEP_UP, s, reasons + ["new device: one-time code required"])
        return Assessment(r, level, ALLOW if level == LOW else STEP_UP, s, reasons)

    def record(self, ctx: LoginContext, outcome: str, now: float | None = None) -> None:
        now = time.time() if now is None else now
        g = self.geo.lookup(ctx.ip)
        self.store.add(username=ctx.username, ts=now, ip=ctx.ip, geo=g,
                       device_id=ctx.device_id, browser=ctx.browser, os=ctx.os,
                       outcome=outcome, local_hour=local_hour(now, g))


class AdaptivePolicy:
    name = "adaptive"

    def __init__(self, engine: RiskEngine):
        self.engine = engine

    def decide(self, ctx, now=None) -> Assessment:
        return self.engine.assess(ctx, now)


class StaticPolicy:
    """Baseline: password + second factor at every login, regardless of risk.

    The risk score is still computed (for logging and comparison) but ignored.
    """
    name = "static"

    def __init__(self, engine: RiskEngine):
        self.engine = engine

    def decide(self, ctx, now=None) -> Assessment:
        a = self.engine.assess(ctx, now)
        if a.blocked:   # an analyst block applies to every policy
            return a
        return Assessment(a.score, a.level, STEP_UP, a.signals, a.reasons)
