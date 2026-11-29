"""Risk-based approval of self-registered accounts ("Create account").

A new account has no sign-in history, so the login model cannot judge it. Registrations get
their own small weighted score, on the same 0-100 scale:

    R = sum_i w_i * s_i,  points w_i summing to 100

    ip_reputation         50   network category (hosting / VPN 0.6, unknown 0.3, Tor 0.9, malicious 1.0)
    ip_registrations      30   other accounts registered from this IP in the last hour (3 = full points)
    device_registrations  10   other accounts registered from this browser (device cookie) in 24 h (2 = full)
    ip_failures           10   accounts with failed sign-ins from this IP in the last 15 minutes (5 = full)

Decision:
    R < review_threshold (30)               -> approved   the account works at once
    R >= review_threshold                   -> pending    waits for an administrator on the dashboard
    malicious / Tor IP, R >= block_score,
    or a blocklisted IP / device            -> blocked    refused straight away

Examples: a home or mobile network scores 0 and is approved; a hosting / VPN network alone scores
30 and waits for review; a fourth sign-up from the same IP within an hour scores 30 and waits.
Kept apart from EngineConfig so the login model and its published results are unchanged.
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

from .engine import LoginContext

APPROVED, PENDING, BLOCKED = "approved", "pending", "blocked"
REG_SIGNALS = ("ip_reputation", "ip_registrations", "device_registrations", "ip_failures")


@dataclass
class RegistrationConfig:
    weights: dict = field(default_factory=lambda: {
        "ip_reputation": 50, "ip_registrations": 30, "device_registrations": 10, "ip_failures": 10})
    review_threshold: float = 30          # at or above: an administrator decides
    block_score: float = 85               # at or above: refused straight away
    block_ip_categories: list = field(default_factory=lambda: ["malicious", "tor"])
    ip_window_s: int = 3600
    ip_registrations_for_max: int = 3
    device_window_s: int = 24 * 3600
    device_registrations_for_max: int = 2
    failure_window_s: int = 15 * 60
    ip_failed_accounts_for_max: int = 5

    def validate(self) -> None:
        if set(self.weights) != set(REG_SIGNALS):
            raise ValueError(f"registration weights must be exactly {REG_SIGNALS}")
        if abs(sum(self.weights.values()) - 100) > 1e-6:
            raise ValueError("registration points must sum to 100")
        if not 0 < self.review_threshold <= self.block_score <= 100:
            raise ValueError("require 0 < review_threshold <= block_score <= 100")

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RegistrationAssessment:
    score: float
    status: str
    signals: dict
    reasons: list

    def to_dict(self) -> dict:
        return {"score": round(self.score, 2), "status": self.status,
                "signals": {k: round(v, 4) for k, v in self.signals.items()}, "reasons": self.reasons}


class RegistrationScorer:
    def __init__(self, engine, config: RegistrationConfig | None = None):
        self.engine = engine                      # shares the store, GeoIP table and IP reputation scores
        self.cfg = config or RegistrationConfig()
        self.cfg.validate()

    def assess(self, ctx: LoginContext, now: float | None = None) -> RegistrationAssessment:
        now = time.time() if now is None else now
        c, store = self.cfg, self.engine.store
        g = self.engine.geo.lookup(ctx.ip)
        cats = self.engine.cfg.ip_category_scores
        reasons: list[str] = []

        rep = cats.get(g.category, cats["unknown"])
        if rep > 0:
            reasons.append(f"IP category '{g.category}'")
        n_ip = store.registrations_from(ip=ctx.ip, since=now - c.ip_window_s, before=now)
        if n_ip:
            reasons.append(f"{n_ip} other account(s) registered from this IP in the last hour")
        n_dev = store.registrations_from(device_id=ctx.device_id, since=now - c.device_window_s,
                                         before=now) if ctx.device_id else 0
        if n_dev:
            reasons.append(f"{n_dev} other account(s) registered from this browser in 24 h")
        n_fail = store.ip_failed_accounts(ctx.ip, now - c.failure_window_s, now)
        if n_fail:
            reasons.append(f"{n_fail} account(s) with failed sign-ins from this IP")

        s = {"ip_reputation": rep,
             "ip_registrations": min(n_ip / c.ip_registrations_for_max, 1.0),
             "device_registrations": min(n_dev / c.device_registrations_for_max, 1.0),
             "ip_failures": min(n_fail / c.ip_failed_accounts_for_max, 1.0)}
        r = sum(c.weights[k] * s[k] for k in REG_SIGNALS)

        block = store.find_block(ip=ctx.ip, device_id=ctx.device_id)
        if block:
            why = f"blocked {block['kind']} {block['value']}" + (f": {block['reason']}" if block["reason"] else "")
            return RegistrationAssessment(100.0, BLOCKED, s, [why] + reasons)
        signs = ([f"{g.category} IP"] if g.category in c.block_ip_categories else []) + \
                ([f"score >= {c.block_score:g}"] if r >= c.block_score else [])
        if signs:
            return RegistrationAssessment(r, BLOCKED, s, reasons + ["blocked: " + ", ".join(signs)])
        if r >= c.review_threshold:
            return RegistrationAssessment(r, PENDING, s, reasons + ["waiting for administrator approval"])
        return RegistrationAssessment(r, APPROVED, s, reasons + ["approved automatically"])
