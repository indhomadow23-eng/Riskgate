"""Engine configuration: points per risk factor, thresholds and signal parameters.

Weighted risk-scoring model on a 0-100 scale. Each factor i has a signal
s_i in [0, 1] and a maximum number of points w_i; the points sum to 100, so

    R = sum_i w_i * s_i   (0 <= R <= 100)

    0  <= R < 30    LOW       password only
    30 <= R < 60    MEDIUM    password + one-time code (TOTP)
    60 <= R < 85    HIGH      password + strong MFA
    85 <= R <= 100  CRITICAL  sign-in blocked; a HIGH login is also raised to
                              CRITICAL on a clear sign of attack (see block_*)

All values are documented so the risk model is fully transparent and
reproducible (Research Gap 3 in Chapter Two).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path

SIGNALS = ("ip_reputation", "geolocation", "device", "time_of_access", "failed_logins")


@dataclass
class EngineConfig:
    # Maximum points w_i of the five risk factors; they must sum to 100.
    weights: dict = field(default_factory=lambda: {
        "ip_reputation": 15,    # unfamiliar IP address / network
        "geolocation": 25,      # unusual location
        "device": 25,           # new device
        "time_of_access": 10,   # unusual login time
        "failed_logins": 25,    # multiple failed attempts
    })
    # R < low_threshold -> LOW; low_threshold <= R < high_threshold -> MEDIUM;
    # high_threshold <= R < block_score -> HIGH; R >= block_score -> CRITICAL.
    low_threshold: float = 30
    high_threshold: float = 60

    # CRITICAL (blocked): R at or above block_score, or a HIGH login with one of these
    # clear signs of attack. Other HIGH logins get strong MFA.
    block_score: float = 85                                  # R at or above this -> CRITICAL
    block_ip_categories: list = field(default_factory=lambda: ["malicious", "tor"])
    block_impossible_travel: bool = True

    # Middle-ground policy (evaluated as a separate condition; off in the final model):
    # any sign-in from a device the user has not used before needs at least a one-time code,
    # even when its score is LOW. Closes the "only the device is new" gap at some friction.
    step_up_new_device: bool = False

    # VPN refinement (off in the final model; evaluated in simulation/refinements.py):
    # when the previous successful sign-in came from a hosting / VPN network, its location is
    # only the VPN exit, so "impossible travel" from it is not treated as a clear sign of attack.
    # The login is still scored (and normally gets strong MFA) but is no longer blocked outright.
    travel_soft_after_vpn: bool = False

    # IP address factor: the larger of the network's reputation score and the
    # unfamiliar-network score (user has never logged in successfully from it).
    ip_unfamiliar: float = 1.0
    # Reputation scores per network category.
    ip_category_scores: dict = field(default_factory=lambda: {
        "residential": 0.0,
        "mobile": 0.0,
        "corporate": 0.0,
        "hosting": 0.6,      # data centres, commercial VPN and proxy exits
        "tor": 0.9,
        "malicious": 1.0,    # address on a threat-intelligence block list
        "unknown": 0.3,
    })

    # Geolocation signal.
    geo_new_city: float = 0.4
    geo_new_country: float = 0.8
    geo_impossible_travel: float = 1.0
    impossible_travel_kmh: float = 900.0     # faster than a commercial flight
    impossible_travel_min_km: float = 500.0  # ignore GeoIP noise for short hops

    # Device signal.
    device_known: float = 0.0
    # New device id but same browser family and OS as a known device. The initial
    # design used 0.5; the evaluation showed this lets context-mimicking attackers
    # in, so the final configuration treats any unseen device as new (1.0).
    device_partial: float = 1.0
    device_new: float = 1.0

    # Time-of-access signal: hours seen in successful history, +/- tolerance.
    hour_tolerance: int = 1
    min_history_for_time: int = 5

    # Failed-login signal (sliding window).
    failure_window_s: int = 15 * 60
    account_failures_for_max: int = 3   # failures on this account -> score 1.0
    ip_accounts_for_max: int = 5        # distinct accounts failed from this IP -> 1.0

    # Cold start: users with fewer successful logins than this get neutral scores.
    min_history: int = 3

    def validate(self) -> None:
        missing = set(SIGNALS) - set(self.weights)
        if missing:
            raise ValueError(f"missing weights for {sorted(missing)}")
        total = sum(self.weights[s] for s in SIGNALS)
        if abs(total - 100) > 1e-6:
            raise ValueError(f"points must sum to 100 (got {total:g})")
        if not 0 <= self.low_threshold < self.high_threshold <= 100:
            raise ValueError("require 0 <= low_threshold < high_threshold <= 100")
        if not self.high_threshold <= self.block_score <= 100.0001:
            raise ValueError("require high_threshold <= block_score <= 100")

    def to_dict(self) -> dict:
        return asdict(self)


def load_config(path: str | Path | None = None, **overrides) -> EngineConfig:
    data = {}
    if path:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    data.update(overrides)
    cfg = EngineConfig(**data)
    cfg.validate()
    return cfg
