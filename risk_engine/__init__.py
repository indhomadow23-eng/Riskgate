"""Adaptive risk-based MFA engine for Single Sign-On.

The engine scores each login attempt from five contextual signals
(IP reputation, geolocation / impossible travel, device, time of access,
failed-login history), combines them into a weighted risk score
R = sum(w_i * s_i), and maps the score to an action: allow, step-up or deny.
"""
from .config import EngineConfig, load_config
from .engine import Assessment, RiskEngine, AdaptivePolicy, StaticPolicy
from .geo import GeoResolver
from .store import EventStore

__all__ = [
    "EngineConfig", "load_config", "Assessment", "RiskEngine",
    "AdaptivePolicy", "StaticPolicy", "GeoResolver", "EventStore",
]
