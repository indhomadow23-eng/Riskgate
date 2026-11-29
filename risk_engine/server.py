"""HTTP JSON API for the risk engine (standard library only).

Keycloak endpoints (header X-Api-Key: <RISK_API_KEY> when that variable is set):
  GET  /health
  POST /assess  {username, ip, user_agent?, browser?, os?, device_id?}
                -> {score, level, action, signals, reasons, blocked}
                Called by the Keycloak RiskAssessmentAuthenticator after the
                password has been verified. A CRITICAL result (action 'deny') is recorded as 'denied'.
  POST /event   {username, ip, type: "LOGIN" | "LOGIN_ERROR", error?}
                Called by the Keycloak RiskEventListener to report the final
                outcome, which updates the user's login history.
  POST /register  {username, ip, user_agent?, device_id?, email?}
                -> {status: approved|pending|blocked, score, signals, reasons, id}
                Called by the Keycloak registration step after "Create account" (registration.py).
  POST /registration-status  {username}  -> {status: approved|pending|blocked|unknown}
                Asked by the Keycloak "waiting for approval" step at each sign-in of a held account.

Monitoring dashboard (HTTP Basic auth, user DASHBOARD_USER / password DASHBOARD_PASSWORD;
disabled when DASHBOARD_PASSWORD is not set):
  GET  /dashboard                     the SIEM-style page
  GET  /api/summary?hours=24          totals, timeline, score histogram, top entities, alerts
  GET  /api/decisions?hours&q&level&action&outcome&username&ip&device_id&limit&failed
                                      failed=1 adds sign-ins stopped at the password step (no score)
  GET  /api/entity?kind=user|ip|device&value=...   investigation view of one entity
  GET  /api/blocks                    blocklist
  GET  /api/policy                    current risk policy (weights, thresholds, signal rules), read-only
  POST /api/blocks    {kind, value, reason?}       block a device / IP / user
  POST /api/unblock   {kind, value}
  GET  /api/audit                     who blocked / unblocked what and who signed in, newest first
  GET  /api/notifications?limit=50    notifications (blocked malicious IPs / devices, user reports) + unread count
  POST /api/notifications/read  {ids?: [..]}       mark some or (without ids) all as read
  GET  /api/device-alerts             "Was this you?" alerts sent to users and their answers
  GET  /api/registrations?status=     self-registered accounts, pending ones first
  POST /api/registrations/decide {id, decision: approve|block, reason?, block_ip?, block_device?}
  Dashboard POSTs must send  X-Requested-With: dashboard  (blocks cross-site form posts).

New-device alerts (public, protected by a per-alert HMAC token in the e-mailed link):
  GET  /security/notice/<id>?t=<token>   page: "Was this you?"
  POST /security/notice/<id>  t, answer=yes|no    "no" blocks the device and alerts the dashboard

Run:  python -m risk_engine.server --geo geo_table.csv --db risk.db --port 8090
"""
from __future__ import annotations

import argparse
import base64
import smtplib
from email.message import EmailMessage
import hashlib
import hmac
import json
import secrets
from http import cookies
import os
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import urllib.request
from urllib.parse import parse_qs, urlencode, urlparse

from .config import SIGNALS, load_config
from .engine import COLD_START_GEO, CRITICAL, DENY, HIGH, LEVELS, LoginContext, RiskEngine
from .geo import GeoResolver
from .registration import APPROVED, BLOCKED, PENDING, RegistrationConfig, RegistrationScorer
from .store import BLOCK_KINDS, EventStore

PENDING_TTL_S = 10 * 60
# Keycloak error of a sign-in stopped at the password step -> text shown on the dashboard.
FAIL_REASON = {"invalid_user_credentials": "Wrong password", "user_not_found": "Unknown user (no such account)",
               "user_temporarily_disabled": "Account temporarily locked (too many wrong passwords)",
               "user_disabled": "Account disabled"}
DASHBOARD_HTML = Path(__file__).with_name("dashboard.html")
LOGIN_HTML = Path(__file__).with_name("login.html")
SESSION_COOKIE = "riskmon_session"
FLOW_COOKIE = "riskmon_flow"     # state + PKCE verifier during a Keycloak sign-in
ID_COOKIE = "riskmon_idt"        # id_token, only sent to /logout to end the Keycloak session
SESSION_TTL_S = 3600            # dashboard sessions last at most one hour
SSO_BUTTON = ('<a class="sso" href="/auth/start">Sign in with RiskGate</a>'
              '<p class="hint">Every administrator sign-in is risk-scored and always needs a one-time code; it is blocked on clear signs of attack. Only accounts with the dashboard administrator role are admitted.</p>')
PASSWORD_FORM = ('<form method="post" action="/login"><label for="u">Username</label>'
                 '<input id="u" name="username" autocomplete="username" required autofocus>'
                 '<label for="p">Password</label><input id="p" name="password" type="password" '
                 'autocomplete="current-password" required><button type="submit">Sign in</button></form>')


def html_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def jwt_claims(token: str) -> dict:
    """Payload of a JWT. The token comes straight from Keycloak's token endpoint over the
    back channel, authenticated with the client secret, so its signature is not re-checked."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


class Mailer:
    """Sends "Was this you?" e-mails (SMTP, e.g. the lab's Mailpit inbox) and signs their links."""

    def __init__(self, secret: bytes, public_url: str, smtp_host: str | None = None, smtp_port: int = 25,
                 sender: str = "security@unilab.test", account_url: str | None = None):
        self.secret, self.public_url = secret, public_url.rstrip("/")
        self.smtp_host, self.smtp_port, self.sender, self.account_url = smtp_host, smtp_port, sender, account_url
        self.sent: list[EmailMessage] = []   # kept for tests when no SMTP server is configured

    def token(self, alert_id: int) -> str:
        return hmac.new(self.secret, f"device-alert:{alert_id}".encode(), hashlib.sha256).hexdigest()[:32]

    def check(self, alert_id: int, token: str) -> bool:
        return hmac.compare_digest(self.token(alert_id), token or "")

    def link(self, alert_id: int) -> str:
        return f"{self.public_url}/security/notice/{alert_id}?t={self.token(alert_id)}"

    def message(self, alert: dict) -> EmailMessage:
        when = time.strftime("%d %b %Y, %H:%M", time.gmtime(alert["ts"] + (alert["tz_offset"] or 0) * 3600))
        where = f"{alert['city']}, {alert['country']}" if alert.get("city") else "an unknown location"
        device = f"{alert.get('browser') or 'a browser'} on {alert.get('os') or 'an unknown system'}"
        link = self.link(alert["id"])
        m = EmailMessage()
        m["Subject"] = "New sign-in to your University Portal account"
        m["From"], m["To"] = f"University IT Security <{self.sender}>", alert["email"]
        m.set_content(
            f"Hello {alert['username']},\n\nYour account was just signed in to from a device we have not seen before:\n\n"
            f"  When:    {when} (local time)\n  Where:   {where}\n  Device:  {device}\n  Network: {alert['ip']}\n\n"
            f"Was this you? Answer here:\n{link}\n\nIf it was you, you can ignore this e-mail.\n"
            "If it was NOT you, open the link and choose \"No, it wasn't me\": that device is blocked at once.\n"
            "Then change your password.\n\nUniversity IT Security")
        m.add_alternative(f"""<div style="font-family:Segoe UI,Arial,sans-serif;max-width:520px;color:#1b2433">
<h2 style="margin:0 0 8px">New sign-in to your account</h2>
<p>Hello {html_escape(alert['username'])}, your account was just signed in to from a device we have not seen before.</p>
<table style="border-collapse:collapse;margin:12px 0">
<tr><td style="padding:4px 16px 4px 0;color:#5e6878">When</td><td>{html_escape(when)} (local time)</td></tr>
<tr><td style="padding:4px 16px 4px 0;color:#5e6878">Where</td><td>{html_escape(where)}</td></tr>
<tr><td style="padding:4px 16px 4px 0;color:#5e6878">Device</td><td>{html_escape(device)}</td></tr>
<tr><td style="padding:4px 16px 4px 0;color:#5e6878">Network</td><td>{html_escape(alert['ip'])}</td></tr></table>
<p><a href="{html_escape(link)}" style="display:inline-block;background:#2a78d6;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none">Was this you? Answer here</a></p>
<p style="color:#5e6878;font-size:13px">If it was you, you can ignore this e-mail. If not, choose "No, it wasn't me" and the device is blocked at once.</p></div>""",
                          subtype="html")
        return m

    def send(self, alert: dict) -> bool:
        msg = self.message(alert)
        if not self.smtp_host:
            self.sent.append(msg)
            return False
        with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as s:
            s.send_message(msg)
        return True


def oidc_token_request(oidc: dict, code: str, verifier: str) -> dict:
    data = urlencode({"grant_type": "authorization_code", "code": code, "code_verifier": verifier,
                      "redirect_uri": oidc["public_url"] + "/auth/callback",
                      "client_id": oidc["client_id"], "client_secret": oidc["secret"]}).encode()
    with urllib.request.urlopen(f"{oidc['internal']}/protocol/openid-connect/token", data, timeout=10) as r:
        return json.loads(r.read())


class RiskService:
    def __init__(self, engine: RiskEngine, decision_log: str | None = None, retention_days: float | None = None,
                 mailer: Mailer | None = None, device_alerts: bool = True,
                 registration_config: RegistrationConfig | None = None):
        self.engine = engine
        self.registrations = RegistrationScorer(engine, registration_config)
        self.decision_log = decision_log
        self.mailer = mailer or Mailer(secrets.token_bytes(32), "http://localhost:8090")
        self.device_alerts_on = device_alerts   # "Was this you?" after a sign-in from a new device
        self._pending: dict[tuple[str, str], tuple] = {}
        self._lock = threading.Lock()
        # Data retention: login history and decisions older than this are deleted (None = keep).
        self.retention_days = retention_days
        self._last_purge = 0.0
        self.purge_if_due(force=True)

    def purge_if_due(self, now: float | None = None, force: bool = False) -> dict | None:
        """Apply the retention period, at most once an hour (blocks and the audit trail are kept)."""
        now = time.time() if now is None else now
        if not self.retention_days or (not force and now - self._last_purge < 3600):
            return None
        self._last_purge = now
        return self.store.purge_before(now - self.retention_days * 86400)

    @property
    def store(self) -> EventStore:
        return self.engine.store

    # ------------------------------------------------------------ Keycloak API
    def assess(self, body: dict) -> dict:
        ctx = LoginContext.from_dict(body)
        now = time.time()
        self.purge_if_due(now)
        a = self.engine.assess(ctx, now)
        d = a.to_dict()
        dec_id = self.store.add_decision(ts=now, username=ctx.username, ip=ctx.ip, device_id=ctx.device_id,
                                         browser=ctx.browser, os=ctx.os, geo=self.engine.geo.lookup(ctx.ip),
                                         score=d["score"], level=a.level, action=a.action,
                                         signals=d["signals"], reasons=a.reasons, blocked=a.blocked)
        if self.decision_log:   # one JSON line per decision, for the usability study logs
            with self._lock, open(self.decision_log, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": now, "username": ctx.username, "ip": ctx.ip, **d}) + "\n")
        if a.action == DENY:
            self.engine.record(ctx, "denied", now)
            self.store.set_decision_outcome(dec_id, "denied")
            self._notify_block(ctx, a, now)
        else:
            # A sign-in from a new device by a user with history gets a "Was this you?" alert once it succeeds.
            new_device = a.signals.get("device", 0) > 0 and self.store.success_count(ctx.username, now) > 0
            with self._lock:
                self._pending[(ctx.username, ctx.ip)] = (now, ctx, dec_id, {"new_device": new_device,
                                                                           "email": body.get("email")})
        return d

    def _notify_block(self, ctx: LoginContext, a, now: float) -> None:
        """Dashboard notification for a blocked sign-in (malicious / Tor IP, blocklist or other clear attack)."""
        g = self.engine.geo.lookup(ctx.ip)
        where = f"{g.city}, {g.country}" if g.country and g.country != "??" else "unknown location"
        detail = f"account {ctx.username} · {ctx.ip} · {where} · score {round(a.score, 1):g}"
        if a.blocked:
            words = a.reasons[0].split() if a.reasons else []
            what = words[1] if len(words) > 1 else "entry"
            value = {"device": ctx.device_id, "ip": ctx.ip, "user": ctx.username}.get(what, ctx.ip)
            name = {"device": "Blocked device", "ip": "Blocked IP address", "user": "Blocked account"}.get(what, "Blocklisted entry")
            self.store.notify(ts=now, severity="high", kind="blocklist", dedupe_key=f"{what}:{value}",
                              title=f"{name} tried to sign in again - refused", detail=detail,
                              username=ctx.username, ip=ctx.ip, device_id=ctx.device_id)
        elif g.category in ("malicious", "tor"):
            label = "Tor exit node" if g.category == "tor" else "Malicious IP"
            self.store.notify(ts=now, severity="high", kind="malicious_ip", dedupe_key=ctx.ip,
                              title=f"{label} blocked: {ctx.ip}", detail=detail,
                              username=ctx.username, ip=ctx.ip, device_id=ctx.device_id)
        else:
            signs = next((r[len("blocked: "):] for r in reversed(a.reasons) if r.startswith("blocked: ")),
                         "clear sign of attack")
            self.store.notify(ts=now, severity="medium", kind="auto_block", dedupe_key=f"{ctx.username}:{ctx.ip}",
                              title=f"Sign-in blocked: {signs}", detail=detail,
                              username=ctx.username, ip=ctx.ip, device_id=ctx.device_id)

    # A failure at the password step never reaches the risk assessment, so it has no score; it is logged
    # for the dashboard, and many of them from one address in the failure window raise a notification.
    FAIL_ALERT_ATTEMPTS = 5        # failed sign-ins from one IP ...
    FAIL_ALERT_ACCOUNTS = 3        # ... or this many different usernames from one IP

    def _failed_login(self, ctx: LoginContext, error: str, now: float) -> None:
        g = self.engine.geo.lookup(ctx.ip)
        self.store.add_failed_login(ts=now, username=ctx.username, ip=ctx.ip, geo=g, error=error)
        n, users = self.store.ip_failed_logins(ctx.ip, now - self.engine.cfg.failure_window_s)
        if n >= self.FAIL_ALERT_ATTEMPTS or users >= self.FAIL_ALERT_ACCOUNTS:
            where = f"{g.city}, {g.country}" if g.country and g.country != "??" else "unknown location"
            minutes = round(self.engine.cfg.failure_window_s / 60)
            self.store.notify(ts=now, severity="medium", kind="failed_logins", dedupe_key=ctx.ip,
                              title=f"Many failed sign-ins from {ctx.ip}",
                              detail=f"{n} failed sign-ins on {users} account name{'s' if users != 1 else ''} in "
                                     f"{minutes} min · {where} · last: {ctx.username} ({FAIL_REASON.get(error, 'failed')})",
                              username=ctx.username, ip=ctx.ip)

    def logs(self, *, since, search=None, limit=300, include_failed=False, **filters) -> list[dict]:
        """Risk decisions, plus (include_failed) sign-ins stopped at the password step, newest first."""
        rows = self.store.decisions(since=since, search=search, limit=limit, **filters)
        outcome = filters.get("outcome") or ""
        if not include_failed or filters.get("level") or filters.get("action") or filters.get("device_id")                 or (outcome and outcome not in ("fail_password", "unknown_user")):
            return rows
        failed = []
        for f in self.store.failed_logins(since=since, search=search, username=filters.get("username"),
                                          ip=filters.get("ip"), limit=limit):
            out = "unknown_user" if f["error"] == "user_not_found" else "fail_password"
            if outcome and out != outcome:
                continue
            failed.append({"id": f"f{f['id']}", "ts": f["ts"], "username": f["username"], "ip": f["ip"],
                           "device_id": None, "browser": None, "os": None, "country": f["country"],
                           "city": f["city"], "category": f["category"], "score": None, "level": None,
                           "action": "none", "signals": {}, "reasons": [FAIL_REASON.get(f["error"], "Sign-in failed")],
                           "blocked": False, "outcome": out, "failed": True, "error": f["error"]})
        return sorted(rows + failed, key=lambda r: r["ts"], reverse=True)[:limit]

    def _device_alert(self, ctx: LoginContext, email: str | None, now: float) -> int:
        g = self.engine.geo.lookup(ctx.ip)
        alert_id = self.store.add_device_alert(ts=now, username=ctx.username, email=email, ip=ctx.ip, geo=g,
                                               device_id=ctx.device_id, browser=ctx.browser, os=ctx.os)
        self.store.notify(ts=now, severity="info", kind="new_device", title=f"New-device alert sent to {ctx.username}",
                          detail=f"{ctx.browser or '?'} on {ctx.os or '?'} · {ctx.ip} · {g.city}, {g.country}"
                                 + ("" if email else " · no e-mail address on the account"),
                          username=ctx.username, ip=ctx.ip, device_id=ctx.device_id)
        if email:
            alert = self.store.device_alert(alert_id)

            def mail():
                try:
                    if self.mailer.send(alert):
                        self.store.set_alert_mailed(alert_id)
                except OSError as e:   # mail server down: the alert stays visible on the dashboard
                    print(f"new-device alert {alert_id}: e-mail not sent ({e})")
            threading.Thread(target=mail, daemon=True).start()
        return alert_id

    def answer_device_alert(self, alert_id: int, answer: str) -> dict:
        """The user's answer to "Was this you?". "no" blocks the device and raises a high-severity notification."""
        alert = self.store.device_alert(alert_id)
        if alert is None:
            raise KeyError("alert")
        status = {"yes": "confirmed", "no": "reported"}[answer]
        now = time.time()
        if not self.store.answer_device_alert(alert_id, status, now):
            return {"status": alert["status"], "changed": False}
        if status == "reported":
            reason = f"reported by {alert['username']}: sign-in was not them"
            if alert["device_id"]:
                self.store.add_block("device", alert["device_id"], reason, now)
                self.store.add_audit(ts=now, actor=alert["username"], via="new-device alert", action="block",
                                     kind="device", value=alert["device_id"], reason=reason)
            self.store.notify(ts=now, severity="high", kind="user_report",
                              title=f"{alert['username']} reported an unknown sign-in - device blocked",
                              detail=f"{alert['browser'] or '?'} on {alert['os'] or '?'} · {alert['ip']} · "
                                     f"{alert['city']}, {alert['country']} · check the account and reset its password",
                              username=alert["username"], ip=alert["ip"], device_id=alert["device_id"])
        return {"status": status, "changed": True}

    def event(self, body: dict) -> dict:
        user, ip, typ = body["username"], body["ip"], body.get("type", "")
        now = time.time()
        with self._lock:
            item = self._pending.pop((user, ip), None)
            for k in [k for k, v in self._pending.items() if now - v[0] > PENDING_TTL_S]:
                del self._pending[k]
        extra = {}
        if item and now - item[0] <= PENDING_TTL_S:
            ctx, assessed, dec_id = item[1], True, item[2]
            extra = item[3] if len(item) > 3 else {}
        else:
            ctx, assessed, dec_id = LoginContext.from_dict(body), False, None
        if typ == "LOGIN":
            outcome = "success"
        elif typ == "LOGIN_ERROR":
            # Password already passed the risk step -> the failure was at the second factor.
            outcome = "fail_mfa" if assessed else "fail_password"
        else:
            return {"recorded": False, "reason": f"ignored event type {typ!r}"}
        self.engine.record(ctx, outcome, now)
        if dec_id is not None:
            self.store.set_decision_outcome(dec_id, outcome)
        if outcome == "fail_password":
            self._failed_login(ctx, body.get("error") or "", now)
        result = {"recorded": True, "outcome": outcome}
        if outcome == "success" and extra.get("new_device") and self.device_alerts_on:
            result["device_alert"] = self._device_alert(ctx, extra.get("email") or body.get("email"), now)
        return result

    # ------------------------------------------------------------ registrations
    def register(self, body: dict) -> dict:
        """Score a new self-registered account: approved, pending (an administrator decides) or blocked."""
        ctx = LoginContext.from_dict(body)
        now = time.time()
        a = self.registrations.assess(ctx, now)
        g = self.engine.geo.lookup(ctx.ip)
        reg_id = self.store.add_registration(
            ts=now, username=ctx.username, email=body.get("email"), ip=ctx.ip, device_id=ctx.device_id,
            browser=ctx.browser, os=ctx.os, geo=g, score=round(a.score, 2), signals=a.to_dict()["signals"],
            reasons=a.reasons, status=a.status, decided_by=None if a.status == PENDING else "risk engine")
        where = f"{g.city}, {g.country}" if g.country and g.country != "??" else "unknown location"
        detail = f"{ctx.ip} · {where} · {g.category} network · score {round(a.score, 1):g}"
        if a.status == PENDING:
            self.store.notify(ts=now, severity="medium", kind="registration_pending",
                              title=f"New account '{ctx.username}' is waiting for approval", detail=detail,
                              username=ctx.username, ip=ctx.ip, device_id=ctx.device_id)
        elif a.status == BLOCKED:
            # Also on the blocklist, so a later sign-in with this account is refused at the risk step.
            reason = f"registration refused automatically (score {round(a.score, 1):g})"
            self.store.add_block("user", ctx.username, reason, now)
            self.store.notify(ts=now, severity="high", kind="registration_blocked",
                              title=f"Registration of '{ctx.username}' refused", detail=detail,
                              username=ctx.username, ip=ctx.ip, device_id=ctx.device_id)
        return {**a.to_dict(), "id": reg_id}

    def registration_status(self, body: dict) -> dict:
        r = self.store.registration_for(body["username"])
        return {"status": "unknown"} if r is None else {"status": r["status"], "id": r["id"]}

    def decide_registration(self, body: dict, actor: str = "?", via: str = "") -> dict:
        """Administrator decision on a registration: approve, or block (optionally its IP and device too)."""
        decision = body.get("decision")
        if decision not in ("approve", "block"):
            raise ValueError("decision must be approve or block")
        r = self.store.registration(int(body["id"]))
        if r is None:
            raise KeyError("registration")
        note = str(body.get("reason", ""))[:200]
        now, user = time.time(), r["username"]
        if decision == "approve":
            self.store.decide_registration(r["id"], APPROVED, actor, now, note)
            if self.store.remove_block("user", user):
                self.store.add_audit(ts=now, actor=actor, via=via, action="unblock", kind="user", value=user)
            self.store.add_audit(ts=now, actor=actor, via=via, action="approve registration", kind="user",
                                 value=user, reason=note)
            return {"id": r["id"], "status": APPROVED}
        self.store.decide_registration(r["id"], BLOCKED, actor, now, note)
        reason = note or "registration rejected by administrator"
        self.store.add_audit(ts=now, actor=actor, via=via, action="reject registration", kind="user",
                             value=user, reason=note)
        targets = [("user", user)] + ([("ip", r["ip"])] if body.get("block_ip") else []) + \
                  ([("device", r["device_id"])] if body.get("block_device") and r["device_id"] else [])
        for kind, value in targets:
            self.store.add_block(kind, value, reason, now)
            self.store.add_audit(ts=now, actor=actor, via=via, action="block", kind=kind, value=value, reason=reason)
        return {"id": r["id"], "status": BLOCKED, "blocked": [f"{k}:{v}" for k, v in targets]}

    # ------------------------------------------------------------ dashboard API
    def summary(self, hours: float) -> dict:
        now = time.time()
        since = now - hours * 3600
        rows = self.store.decisions(since=since, limit=100_000)
        n = len(rows)
        levels = Counter(r["level"] for r in rows)
        outcomes = Counter(r["outcome"] or "pending" for r in rows)
        # Timeline: about 24-60 buckets across the window, counts per level.
        step = max(60, int(hours * 3600 / 48) // 60 * 60)
        start = int(since // step * step)
        nb = int((now - start) // step) + 1
        timeline = [{"t": start + i * step, **{lv: 0 for lv in LEVELS}} for i in range(nb)]
        for r in rows:
            i = int((r["ts"] - start) // step)
            if 0 <= i < nb:
                timeline[i][r["level"]] = timeline[i].get(r["level"], 0) + 1
        hist = [0] * 20   # score histogram, bins of 5 points
        for r in rows:
            hist[min(int(r["score"] // 5), 19)] += 1
        # Blocked logins are forced to 1.0, so only unblocked ones are explained by the signals.
        w = self.engine.cfg.weights
        scored = [r for r in rows if not r["blocked"]]
        m = len(scored)
        contrib = {k: (sum(w[k] * r["signals"].get(k, 0.0) for r in scored) / m if m else 0.0) for k in SIGNALS}

        def top(key):
            agg: dict = {}
            for r in rows:
                k = r[key]
                if not k:
                    continue
                e = agg.setdefault(k, {"value": k, "count": 0, "max_score": 0.0, "high": 0, "critical": 0, "sum": 0.0})
                e["count"] += 1
                e["sum"] += r["score"]
                e["high"] += r["level"] == HIGH
                e["critical"] += r["level"] == CRITICAL
                e["max_score"] = max(e["max_score"], r["score"])
            for e in agg.values():
                e["avg_score"] = round(e.pop("sum") / e["count"], 4)
            return sorted(agg.values(), key=lambda e: (-e["max_score"], -e["count"]))[:8]

        alerts = [r for r in rows if r["level"] in (HIGH, CRITICAL) or r["outcome"] in ("fail_mfa", "fail_strong_mfa")][:25]
        return {"now": now, "hours": hours, "total": n,
                "levels": {k: levels.get(k, 0) for k in LEVELS},
                "actions": {k: sum(r["action"] == k for r in rows) for k in ("allow", "step_up", "strong_mfa", "deny")},
                "outcomes": dict(outcomes),
                "avg_score": round(sum(r["score"] for r in rows) / n, 4) if n else 0.0,
                "blocked_attempts": sum(r["blocked"] for r in rows),
                "active_blocks": len(self.store.blocks()),
                "pending_registrations": self.store.pending_registrations(),
                "registrations": self._registration_summary(since),
                "bucket_s": step, "timeline": timeline, "score_hist": hist,
                "thresholds": {"low": self.engine.cfg.low_threshold, "high": self.engine.cfg.high_threshold,
                               "block": self.engine.cfg.block_score},
                "weights": w, "signal_contribution": {k: round(v, 4) for k, v in contrib.items()},
                "avg_unblocked_score": round(sum(r["score"] for r in scored) / m, 4) if m else 0.0,
                "top_users": top("username"), "top_ips": top("ip"), "top_devices": top("device_id"),
                "alerts": alerts}

    def _registration_summary(self, since: float) -> dict:
        regs = [r for r in self.store.registrations(limit=5000) if r["ts"] >= since]
        regs.sort(key=lambda r: -r["ts"])
        return {"total": len(regs), **{s: sum(r["status"] == s for r in regs) for s in (APPROVED, PENDING, BLOCKED)},
                "recent": regs[:8]}

    def entity(self, kind: str, value: str) -> dict:
        col = {"user": "username", "ip": "ip", "device": "device_id"}.get(kind)
        if not col or not value:
            raise ValueError("kind must be user, ip or device, and value must be set")
        decs = self.store.decisions(limit=500, **{col: value})
        events = self.store.events_for(**{col: value}, limit=200)
        related = {name: sorted({d[c] for d in decs if d[c]} - ({value} if c == col else set()))
                   for name, c in (("users", "username"), ("ips", "ip"), ("devices", "device_id"))}
        places = sorted({f"{d['city']}, {d['country']}" if d["country"] not in (None, "??") else "unknown"
                         for d in decs})
        blocks = {b["kind"] + ":" + b["value"]: b for b in self.store.blocks()}
        n = len(decs)
        return {"kind": kind, "value": value,
                "registration": self.store.registration_for(value) if kind == "user" else None,
                "block": blocks.get(f"{kind}:{value}"),
                "blocked_related": [b for k, b in blocks.items()
                                    if k.split(":", 1)[1] in related["users"] + related["ips"] + related["devices"]],
                "first_seen": min((d["ts"] for d in decs), default=None),
                "last_seen": max((d["ts"] for d in decs), default=None),
                "total": n, "avg_score": round(sum(d["score"] for d in decs) / n, 4) if n else 0.0,
                "max_score": max((d["score"] for d in decs), default=0.0),
                "levels": dict(Counter(d["level"] for d in decs)),
                "outcomes": dict(Counter(e["outcome"] for e in events)),
                "related": related, "places": places,
                "decisions": decs[:200], "events": events}

    def block(self, body: dict, actor: str = "?", via: str = "") -> dict:
        kind, value = body.get("kind"), str(body.get("value", "")).strip()
        if kind not in BLOCK_KINDS:
            raise ValueError(f"kind must be one of {BLOCK_KINDS}")
        reason = str(body.get("reason", ""))[:200]
        now = time.time()
        self.store.add_block(kind, value, reason, now)
        self.store.add_audit(ts=now, actor=actor, via=via, action="block", kind=kind, value=value, reason=reason)
        return {"blocked": True, "kind": kind, "value": value}

    def unblock(self, body: dict, actor: str = "?", via: str = "") -> dict:
        kind, value = body.get("kind", ""), str(body.get("value", ""))
        removed = self.store.remove_block(kind, value)
        if removed:
            self.store.add_audit(ts=time.time(), actor=actor, via=via, action="unblock", kind=kind, value=value)
        return {"removed": removed}


NOTICE_STYLE = """body{margin:0;background:#f4f6fa;color:#1b2433;font:15px/1.5 system-ui,'Segoe UI',sans-serif}
main{max-width:520px;margin:48px auto;padding:0 16px}.card{background:#fff;border:1px solid #dce2ec;border-radius:14px;padding:24px 28px}
h1{font-size:22px;margin:0 0 6px}td{padding:4px 16px 4px 0;vertical-align:top}td:first-child{color:#5e6878}
form{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}button{font:inherit;border:0;border-radius:8px;padding:10px 16px;cursor:pointer}
.yes{background:#e2f2e8;color:#14532d}.no{background:#b42b2b;color:#fff}.done{border-radius:10px;padding:12px 14px;margin-top:16px}
.ok{background:#e2f2e8}.bad{background:#fbe4e4}.brand{color:#2a78d6;font-weight:600;margin-bottom:14px}"""


def notice_page(title: str, body: str) -> bytes:
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{html_escape(title)}</title><style>{NOTICE_STYLE}</style></head><body><main>'
            f'<p class="brand">University Portal · IT Security</p><div class="card"><h1>{html_escape(title)}</h1>{body}</div>'
            '</main></body></html>').encode()


def notice_body(alert: dict, token: str, account_url: str | None) -> str:
    when = time.strftime("%d %b %Y, %H:%M", time.gmtime(alert["ts"] + (alert["tz_offset"] or 0) * 3600))
    rows = "".join(f"<tr><td>{k}</td><td>{html_escape(str(v))}</td></tr>" for k, v in [
        ("Account", alert["username"]), ("When", f"{when} (local time)"),
        ("Where", f"{alert['city']}, {alert['country']}" if alert.get("city") else "unknown"),
        ("Device", f"{alert.get('browser') or '?'} on {alert.get('os') or '?'}"), ("Network", alert["ip"])])
    html = f"<p>Your account was signed in to from a new device.</p><table>{rows}</table>"
    change = (f' <a href="{html_escape(account_url)}">Change your password now</a>.' if account_url
              else " Change your password now.")
    if alert["status"] == "open":
        t = html_escape(token)
        html += (f'<form method="post"><input type="hidden" name="t" value="{t}">'
                 '<button class="yes" name="answer" value="yes">Yes, it was me</button>'
                 '<button class="no" name="answer" value="no">No, it wasn&#39;t me</button></form>')
    elif alert["status"] == "confirmed":
        html += '<p class="done ok">Thank you. You confirmed this sign-in; nothing else to do.</p>'
    else:
        html += ('<p class="done bad"><b>That device has been blocked</b> and the security team has been alerted.'
                 f'{change}</p>')
    return html


def make_handler(service: RiskService, api_key: str | None, dashboard_password: str | None = None,
                 dashboard_user: str = "admin", oidc: dict | None = None):
    """oidc (optional): {"issuer", "internal", "client_id", "secret", "public_url", "role"}. When set,
    administrators sign in through Keycloak (RiskGate) and must hold `role`; the
    dashboard_user/password pair is then only a service account for the API (HTTP Basic)."""
    expected_auth = None
    if dashboard_password:
        token = base64.b64encode(f"{dashboard_user}:{dashboard_password}".encode()).decode()
        expected_auth = f"Basic {token}"
    enabled = bool(expected_auth or oidc)
    session_key = secrets.token_bytes(32)   # sessions end when the service restarts

    def sign(text: str) -> str:
        return hmac.new(session_key, text.encode(), hashlib.sha256).hexdigest()

    def make_session(user: str, via: str) -> str:
        exp = str(int(time.time()) + SESSION_TTL_S)
        return f"{user}|{via}|{exp}|{sign(f'{user}|{via}|{exp}')}"

    def read_session(value: str):
        """(user, via) of a valid session cookie, or None."""
        try:
            user, via, exp, sig = value.split("|")
            ok = hmac.compare_digest(sig, sign(f"{user}|{via}|{exp}")) and int(exp) > time.time()
        except ValueError:
            return None
        return (user, via) if ok else None

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, obj, ctype="application/json", extra=None):
            data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            # Never framed by another site (clickjacking on Block buttons), no MIME sniffing, no referrer leaks.
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _cookie(self, name):
            jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            return jar[name].value if name in jar else None

        def _who(self):
            """(user, via) for a signed-in session or the API service account, else None."""
            if expected_auth and hmac.compare_digest(self.headers.get("Authorization", ""), expected_auth):
                return (dashboard_user, "api")
            value = self._cookie(SESSION_COOKIE)
            return read_session(value) if value else None

        def _authed(self) -> bool:
            return self._who() is not None

        def _dashboard_ok(self, page: bool = False) -> bool:
            if not enabled:
                self._send(404, {"error": "dashboard disabled: set DASHBOARD_PASSWORD or DASHBOARD_OIDC_*"})
                return False
            if not self._authed():
                if page:   # send browsers to the sign-in page instead of a native pop-up
                    self._redirect("/login")
                else:
                    self._send(401, {"error": "login required"})
                return False
            return True

        def _redirect(self, location, extra=None):
            self._send(302, b"", "text/plain", {"Location": location, **(extra or {})})

        def _login_page(self, code=200, error="", info="", extra=None):
            msg = (f'<p class="err" role="alert">{error}</p>' if error else "") + \
                  (f'<p class="info" role="status">{info}</p>' if info else "")
            form = SSO_BUTTON if oidc else PASSWORD_FORM
            html = LOGIN_HTML.read_text(encoding="utf-8").replace("<!--ERROR-->", msg).replace("<!--FORM-->", form)
            self._send(code, html.encode(), "text/html; charset=utf-8",
                       {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
                        **(extra or {})})

        # ---- sign-in through Keycloak (RiskGate), authorisation code + PKCE
        def _oidc_start(self):
            state, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            exp = str(int(time.time()) + 600)
            flow = f"{state}|{verifier}|{exp}|{sign(f'{state}|{verifier}|{exp}')}"
            q = urlencode({"client_id": oidc["client_id"], "response_type": "code", "scope": "openid",
                           "redirect_uri": oidc["public_url"] + "/auth/callback", "state": state,
                           "code_challenge": challenge, "code_challenge_method": "S256"})
            self._redirect(f"{oidc['issuer']}/protocol/openid-connect/auth?{q}",
                           {"Set-Cookie": f"{FLOW_COOKIE}={flow}; Path=/auth; Max-Age=600; HttpOnly; SameSite=Lax"})

        def _oidc_callback(self, q):
            clear_flow = {"Set-Cookie": f"{FLOW_COOKIE}=; Path=/auth; Max-Age=0; HttpOnly; SameSite=Lax"}
            try:
                state, verifier, exp, sig = (self._cookie(FLOW_COOKIE) or "").split("|")
                ok = hmac.compare_digest(sig, sign(f"{state}|{verifier}|{exp}")) and int(exp) > time.time()
            except ValueError:
                ok = False
            if not ok or not hmac.compare_digest(q.get("state", ""), state):
                return self._login_page(400, "The sign-in expired or was not started here. Please try again.",
                                        extra=clear_flow)
            if "code" not in q:   # cancelled, or refused by the identity provider
                return self._login_page(401, "Sign-in was not completed.", extra=clear_flow)
            try:
                tok = oidc_token_request(oidc, q["code"], verifier)
                claims = jwt_claims(tok["access_token"])
            except (OSError, ValueError, KeyError):
                return self._login_page(502, "Could not reach the identity provider. Please try again.",
                                        extra=clear_flow)
            if claims.get("iss") != oidc["issuer"] or claims.get("azp") != oidc["client_id"] \
                    or claims.get("exp", 0) < time.time():
                return self._login_page(401, "The sign-in token was not valid.", extra=clear_flow)
            user = claims.get("preferred_username", "?")
            if oidc["role"] not in claims.get("realm_access", {}).get("roles", []):
                return self._login_page(403, f"The account “{html_escape(user)}” is not a dashboard administrator.",
                                        extra=clear_flow)
            service.store.add_audit(ts=time.time(), actor=user, via="adaptive-mfa", action="sign-in")
            session = f"{SESSION_COOKIE}={make_session(user, 'adaptive-mfa')}; Path=/; Max-Age={SESSION_TTL_S}; " \
                      "HttpOnly; SameSite=Lax"
            id_hint = f"{ID_COOKIE}={tok.get('id_token', '')}; Path=/logout; Max-Age={SESSION_TTL_S}; HttpOnly; SameSite=Lax"
            self.send_response(302)
            self.send_header("Location", "/dashboard")
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            for c in (session, id_hint, clear_flow["Set-Cookie"]):
                self.send_header("Set-Cookie", c)
            self.end_headers()

        def _logout(self):
            id_token = self._cookie(ID_COOKIE)
            self.send_response(302)
            if oidc:   # also end the Keycloak session, then come back to the sign-in page
                q = {"client_id": oidc["client_id"], "post_logout_redirect_uri": oidc["public_url"] + "/login"}
                if id_token:
                    q["id_token_hint"] = id_token
                self.send_header("Location", f"{oidc['issuer']}/protocol/openid-connect/logout?{urlencode(q)}")
            else:
                self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Set-Cookie", f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
            self.send_header("Set-Cookie", f"{ID_COOKIE}=; Path=/logout; Max-Age=0; HttpOnly; SameSite=Lax")
            self.end_headers()

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path == "/health":
                return self._send(200, {"status": "ok"})
            if u.path == "/":
                return self._redirect("/dashboard")
            if u.path in ("/login", "/auth/start", "/auth/callback") and not enabled:
                return self._send(404, {"error": "dashboard disabled"})
            if u.path == "/login":
                return self._redirect("/dashboard") if self._authed() else self._login_page()
            if u.path == "/auth/start" and oidc:
                return self._oidc_start()
            if u.path == "/auth/callback" and oidc:
                return self._oidc_callback(q)
            if u.path == "/logout":
                return self._logout()
            if u.path.startswith("/security/notice/"):
                return self._notice(u.path, q)
            if u.path == "/api/me":
                who = self._who()
                return self._send(200, {"user": who[0], "via": who[1]}) if who else self._send(401, {"error": "login required"})
            if u.path in ("/dashboard", "/dashboard/") or u.path.startswith("/api/"):
                if not self._dashboard_ok(page=u.path.startswith("/dashboard")):
                    return
                try:
                    if u.path.startswith("/dashboard"):
                        return self._send(200, DASHBOARD_HTML.read_bytes(), "text/html; charset=utf-8",
                                          {"Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
                                                                      "script-src 'unsafe-inline'; img-src 'self' data:"})
                    if u.path == "/api/summary":
                        return self._send(200, service.summary(float(q.get("hours", 24))))
                    if u.path == "/api/decisions":
                        hours = float(q.get("hours", 24))
                        rows = service.logs(
                            since=time.time() - hours * 3600, search=q.get("q"), limit=min(int(q.get("limit", 300)), 2000),
                            include_failed=q.get("failed") == "1",
                            **{k: q.get(k) for k in ("username", "ip", "device_id", "level", "action", "outcome")})
                        return self._send(200, {"decisions": rows})
                    if u.path == "/api/entity":
                        return self._send(200, service.entity(q.get("kind", ""), q.get("value", "")))
                    if u.path == "/api/blocks":
                        return self._send(200, {"blocks": service.store.blocks()})
                    if u.path == "/api/policy":   # read-only: the dashboard cannot change the policy
                        return self._send(200, {"config": service.engine.cfg.to_dict(), "signals": list(SIGNALS),
                                                "cold_start_geo": COLD_START_GEO, "active_blocks": len(service.store.blocks()),
                                                "retention_days": service.retention_days,
                                                "registration": service.registrations.cfg.to_dict()})
                    if u.path == "/api/registrations":
                        return self._send(200, {"registrations": service.store.registrations(
                            q.get("status") or None, min(int(q.get("limit", 200)), 1000)),
                            "pending": service.store.pending_registrations()})
                    if u.path == "/api/audit":
                        return self._send(200, {"audit": service.store.audit(int(q.get("limit", 200)))})
                    if u.path == "/api/notifications":
                        return self._send(200, {**service.store.notifications(min(int(q.get("limit", 50)), 200)),
                                                "pending_registrations": service.store.pending_registrations()})
                    if u.path == "/api/device-alerts":
                        return self._send(200, {"alerts": service.store.device_alerts(min(int(q.get("limit", 100)), 500))})
                except (KeyError, ValueError) as e:
                    return self._send(400, {"error": f"bad request: {e}"})
            self._send(404, {"error": "not found"})

        def _notice(self, path, q, form=None):
            """The "Was this you?" page from the new-device e-mail (GET shows it, POST records the answer)."""
            html_type = "text/html; charset=utf-8"
            try:
                alert_id = int(path.rsplit("/", 1)[1])
            except ValueError:
                alert_id = 0
            token = (form if form is not None else q).get("t", "")
            alert = service.store.device_alert(alert_id) if alert_id else None
            if alert is None or not service.mailer.check(alert_id, token):
                return self._send(403, notice_page("Link not valid", "<p>This link is not valid or has expired.</p>"), html_type)
            if form is not None:
                answer = form.get("answer")
                if answer not in ("yes", "no"):
                    return self._send(400, notice_page("Please choose", "<p>Choose yes or no.</p>"), html_type)
                service.answer_device_alert(alert_id, answer)
                alert = service.store.device_alert(alert_id)
            return self._send(200, notice_page("Was this you?", notice_body(alert, token, service.mailer.account_url)),
                              html_type, {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                                                     "form-action 'self'; frame-ancestors 'none'"})

        def do_POST(self):
            path = urlparse(self.path).path
            if path.startswith("/security/notice/"):
                n = min(int(self.headers.get("Content-Length", 0)), 2048)
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}
                return self._notice(path, {}, form)
            if path == "/login" and oidc:   # password sign-in is off: administrators use adaptive MFA
                return self._login_page(405, "Password sign-in is turned off. Use the button below.")
            if path == "/login" and expected_auth is not None:
                n = min(int(self.headers.get("Content-Length", 0)), 4096)
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}
                user, pw = form.get("username", ""), form.get("password", "")
                given = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
                if hmac.compare_digest(given, expected_auth):
                    service.store.add_audit(ts=time.time(), actor=user, via="password", action="sign-in")
                    cookie = (f"{SESSION_COOKIE}={make_session(user, 'password')}; Path=/; Max-Age={SESSION_TTL_S}; "
                              "HttpOnly; SameSite=Lax")
                    return self._redirect("/dashboard", {"Set-Cookie": cookie})
                time.sleep(0.5)   # slow down password guessing
                return self._login_page(401, "Wrong username or password.")
            if path.startswith("/api/"):
                if not self._dashboard_ok():
                    return
                if self.headers.get("X-Requested-With") != "dashboard":
                    return self._send(403, {"error": "missing X-Requested-With: dashboard"})
                try:
                    who, via = self._who()
                    if path == "/api/blocks":
                        return self._send(200, service.block(self._body(), who, via))
                    if path == "/api/unblock":
                        return self._send(200, service.unblock(self._body(), who, via))
                    if path == "/api/registrations/decide":
                        return self._send(200, service.decide_registration(self._body(), who, via))
                    if path == "/api/notifications/read":
                        ids = self._body().get("ids")
                        return self._send(200, {"marked": service.store.mark_read(ids)})
                    return self._send(404, {"error": "not found"})
                except (KeyError, ValueError) as e:
                    return self._send(400, {"error": f"bad request: {e}"})
            if api_key and self.headers.get("X-Api-Key") != api_key:
                return self._send(401, {"error": "unauthorised"})
            try:
                body = self._body()
                if path == "/assess":
                    return self._send(200, service.assess(body))
                if path == "/event":
                    return self._send(200, service.event(body))
                if path == "/register":
                    return self._send(200, service.register(body))
                if path == "/registration-status":
                    return self._send(200, service.registration_status(body))
                self._send(404, {"error": "not found"})
            except (KeyError, ValueError) as e:
                self._send(400, {"error": f"bad request: {e}"})

        def log_message(self, fmt, *args):  # quieter logs
            if os.environ.get("RISK_LOG_REQUESTS"):
                super().log_message(fmt, *args)

    return Handler


def main():
    p = argparse.ArgumentParser(description="Adaptive MFA risk engine service")
    p.add_argument("--geo", required=True, help="CSV of CIDR -> location/category")
    p.add_argument("--geo-local", default=None,
                   help="optional CSV, same columns: this deployment's own networks (wins over --geo)")
    p.add_argument("--db", default="risk.db")
    p.add_argument("--config", default=None, help="JSON engine config (weights, thresholds)")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8090)
    p.add_argument("--decision-log", default=None, help="append each decision as a JSON line")
    a = p.parse_args()
    store = EventStore(a.db)
    engine = RiskEngine(load_config(a.config), store, GeoResolver.from_csv(a.geo, a.geo_local))
    retention = float(os.environ.get("RETENTION_DAYS", "90") or 0) or None   # 0 = keep everything
    # Links in new-device e-mails must stay valid across restarts, so their key is derived from a lab secret.
    key_src = os.environ.get("NOTICE_SECRET") or os.environ.get("RISK_API_KEY")
    mailer = Mailer(hashlib.sha256(b"notice:" + key_src.encode()).digest() if key_src else secrets.token_bytes(32),
                    os.environ.get("NOTICE_PUBLIC_URL", f"http://localhost:{a.port}"),
                    os.environ.get("SMTP_HOST") or None, int(os.environ.get("SMTP_PORT", "25")),
                    os.environ.get("MAIL_FROM", "security@unilab.test"), os.environ.get("ACCOUNT_URL") or None)
    service = RiskService(engine, a.decision_log, retention, mailer,
                          os.environ.get("NEW_DEVICE_ALERTS", "1") != "0")
    pw = os.environ.get("DASHBOARD_PASSWORD")
    env = os.environ
    oidc = None
    if env.get("DASHBOARD_OIDC_ISSUER") and env.get("DASHBOARD_OIDC_SECRET"):
        oidc = {"issuer": env["DASHBOARD_OIDC_ISSUER"].rstrip("/"),
                "internal": env.get("DASHBOARD_OIDC_INTERNAL", env["DASHBOARD_OIDC_ISSUER"]).rstrip("/"),
                "client_id": env.get("DASHBOARD_OIDC_CLIENT_ID", "risk-dashboard"),
                "secret": env["DASHBOARD_OIDC_SECRET"],
                "public_url": env.get("DASHBOARD_PUBLIC_URL", f"http://localhost:{a.port}").rstrip("/"),
                "role": env.get("DASHBOARD_ROLE", "risk-admin")}
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(service, env.get("RISK_API_KEY"), pw,
                                                             env.get("DASHBOARD_USER", "admin"), oidc))
    print(f"risk engine listening on {a.host}:{a.port}; dashboard "
          + ("sign-in via adaptive MFA (OIDC)" if oidc else "password sign-in" if pw else "disabled"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        store.close()


if __name__ == "__main__":
    main()
