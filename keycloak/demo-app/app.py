"""Demo service provider (OIDC) for the usability study: the "University Portal".

Two sign-in systems, one per Keycloak realm:
  static    Static MFA                  password + one-time code at every sign-in
  adaptive  RiskGate (adaptive MFA)    risk score 0-100 decides: password only,
                                        password + one-time code, password + passkey, or block

STUDY_MODE=1 hides the real names (shown as System A / System B), the risk card and the
dashboard link, so that participants' ratings are not influenced by the labels (Section 3.3.2).

Records, for every sign-in, the time from clicking "Sign in" to returning with an
authorisation code, and writes it to /logs/logins.csv:
    ts, realm, username, task, login_time_s
"Create account" opens Keycloak's self-registration page; those rows have task "registration".
"""
import base64
import csv
import json
import os
import secrets
import time
import urllib.parse
import urllib.request
from pathlib import Path

from flask import Flask, redirect, render_template_string, request, session, url_for

KC_PUBLIC = os.environ.get("KEYCLOAK_PUBLIC_URL", "http://localhost:8080")
KC_INTERNAL = os.environ.get("KEYCLOAK_INTERNAL_URL", KC_PUBLIC)
APP_URL = os.environ.get("APP_PUBLIC_URL", "http://localhost:5000")
CLIENT_ID = "demo-app"
CLIENT_SECRET = os.environ.get("CLIENT_SECRET", "demo-app-secret")
LOG = Path(os.environ.get("LOG_DIR", "/logs")) / "logins.csv"
STUDY_MODE = os.environ.get("STUDY_MODE", "0") == "1"
RISK_URL = os.environ.get("RISK_ENGINE_URL", "http://risk-engine:8090")
RISK_AUTH = os.environ.get("RISK_DASHBOARD_AUTH", "")          # "user:password" for the risk card
DASHBOARD_URL = os.environ.get("DASHBOARD_PUBLIC_URL", "http://localhost:8090/dashboard")
# Sign the user out (portal and Keycloak) after this many minutes away from the portal: the tab hidden,
# another window or app in front, or the browser closed. 0 turns it off.
AWAY_S = int(float(os.environ.get("AWAY_TIMEOUT_MIN", "10")) * 60)

SYSTEMS = {
    "static": {"name": "Static MFA", "short": "Static MFA", "study": "System B", "accent": "static",
               "tagline": "The same strong check for every sign-in.",
               "steps": ["Password", "One-time code from your authenticator app, every time"],
               "facts": [("Second factor", "Always"), ("Risk analysis", "None"), ("Best for", "Uniform policy")]},
    "adaptive": {"name": "RiskGate", "short": "RiskGate", "study": "System A", "accent": "adaptive",
                 "tagline": "Adaptive risk-based MFA: checks scale with the risk of each sign-in.",
                 "steps": ["Password", "Risk engine scores device, location, network, time and failed attempts (0-100)",
                           "Low: done · Medium: one-time code · High: strong MFA · Critical: block"],
                 "facts": [("Second factor", "Only when risky"), ("Risk analysis", "5 factors, 0–100"),
                           ("High risk", "Passkey or block")]},
}
ORDER = ("static", "adaptive")

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", secrets.token_hex(16))


def label(realm):
    return SYSTEMS[realm]["study"] if STUDY_MODE else SYSTEMS[realm]["name"]


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>University Portal</title>
<style>
:root{color-scheme:light;--page:#f3f5f9;--surface:#fff;--surface-2:#eef1f6;--ink:#0d1220;--ink-2:#4a5162;--muted:#8a90a0;
--border:rgba(13,18,32,.10);--static:#2a78d6;--static-bg:#e8f1fc;--adaptive:#6a4fd8;--adaptive-2:#14a37f;--adaptive-bg:#efeafd;
--good:#0ca30c;--warning:#fab219;--high:#e8730c;--critical:#d03b3b;--crit-level:#8b1030;--hero-a:#0f1b3d;--hero-b:#26135c;--shadow:0 8px 30px rgba(15,27,61,.08)}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--crit-level:#c2185b;--page:#0a0d14;--surface:#141925;--surface-2:#1c2231;--ink:#eef0f5;
--ink-2:#b9bfcc;--muted:#7d8496;--border:rgba(255,255,255,.10);--static:#4a92ea;--static-bg:#14233a;--adaptive:#9a85f0;
--adaptive-2:#22c497;--adaptive-bg:#211a3a;--hero-a:#0b1430;--hero-b:#1d0f47;--shadow:0 8px 30px rgba(0,0,0,.35)}}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:inherit}
.hero{background:linear-gradient(135deg,var(--hero-a),var(--hero-b));color:#fff;padding:28px 16px 84px;position:relative;overflow:hidden}
.hero:after{content:"";position:absolute;inset:0;background:radial-gradient(600px 260px at 85% 10%,rgba(34,196,151,.25),transparent 60%),
radial-gradient(500px 240px at 10% 120%,rgba(74,146,234,.30),transparent 60%);pointer-events:none}
.wrap{max-width:1040px;margin:0 auto;position:relative;z-index:1}
.top{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.logo{display:flex;align-items:center;gap:10px;font-weight:700;font-size:18px;letter-spacing:.01em}
.logo .mark{width:34px;height:34px;border-radius:10px;display:grid;place-items:center;background:linear-gradient(135deg,#4a92ea,#6a4fd8)}
.spacer{flex:1}
.chip{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;padding:4px 10px;border-radius:999px;background:rgba(255,255,255,.12);color:#dfe6ff;border:1px solid rgba(255,255,255,.16);text-decoration:none}
.chip:hover{background:rgba(255,255,255,.2)}
.hero h1{font-size:clamp(26px,4vw,38px);line-height:1.15;margin:34px 0 10px;max-width:720px}
.hero p{margin:0;color:#c9d2ec;max-width:640px}
main.wrap{margin-top:-56px;padding:0 16px 40px}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:16px;box-shadow:var(--shadow);padding:22px;display:flex;flex-direction:column;min-width:0}
.card .bar{height:4px;border-radius:4px;margin:-22px -22px 18px;border-radius:16px 16px 0 0}
.card.static .bar{background:var(--static)}.card.adaptive .bar{background:linear-gradient(90deg,var(--adaptive),var(--adaptive-2))}
.head{display:flex;align-items:center;gap:12px}
.icon{width:44px;height:44px;border-radius:12px;display:grid;place-items:center;flex:none}
.card.static .icon{background:var(--static-bg);color:var(--static)}.card.adaptive .icon{background:var(--adaptive-bg);color:var(--adaptive)}
.card h2{margin:0;font-size:19px}.card .tag{color:var(--ink-2);font-size:14px;margin:2px 0 0}
ol.steps{margin:16px 0 14px;padding:0;list-style:none;counter-reset:s}
ol.steps li{counter-increment:s;display:flex;gap:10px;padding:6px 0;color:var(--ink-2);font-size:14px}
ol.steps li:before{content:counter(s);flex:none;width:22px;height:22px;border-radius:50%;display:grid;place-items:center;font-size:12px;font-weight:700;background:var(--surface-2);color:var(--ink)}
.facts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:auto 0 16px}
.fact{background:var(--surface-2);border-radius:10px;padding:8px 10px}.fact b{display:block;font-size:13px}.fact span{font-size:11.5px;color:var(--muted)}
.actions{display:flex;gap:10px;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:10px 16px;border-radius:10px;font-weight:600;text-decoration:none;border:1px solid transparent;font-size:14.5px}
.btn.primary{color:#fff;flex:1}.card.static .btn.primary{background:var(--static)}
.card.adaptive .btn.primary{background:linear-gradient(90deg,var(--adaptive),#5a6fe0)}
.btn.ghost{border-color:var(--border);color:var(--ink);background:transparent}.btn:hover{filter:brightness(1.07)}
.btn:focus-visible{outline:2px solid var(--static);outline-offset:2px}
.bands{display:flex;gap:2px;height:8px;border-radius:6px;overflow:hidden;margin:4px 0 6px}
.bands i{display:block}.bands .l{flex:30;background:var(--good)}.bands .m{flex:30;background:var(--warning)}.bands .h{flex:25;background:var(--high)}.bands .c{flex:15;background:var(--crit-level)}
.bandlab{display:flex;justify-content:space-between;font-size:11.5px;color:var(--muted);margin-bottom:12px}
.note{margin-top:22px;background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:16px 18px;color:var(--ink-2);font-size:14px}
.note h3{margin:0 0 6px;color:var(--ink);font-size:15px}
.welcome{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:18px}
.big{font-size:44px;font-weight:750;line-height:1}
.lvl{display:inline-flex;align-items:center;gap:6px;font-weight:700;font-size:13px;padding:4px 10px;border-radius:999px;background:var(--surface-2)}
.dot{width:10px;height:10px;border-radius:50%}
.meter{height:10px;border-radius:6px;background:var(--surface-2);overflow:hidden;margin:12px 0}.meter i{display:block;height:100%;border-radius:6px}
ul.reasons{margin:8px 0 0;padding-left:18px;color:var(--ink-2);font-size:14px}
.muted{color:var(--muted)}.kv{display:grid;grid-template-columns:120px 1fr;gap:6px 10px;font-size:14px;margin:12px 0}.kv dt{color:var(--muted)}.kv dd{margin:0}
footer{color:var(--muted);font-size:12.5px;text-align:center;padding:10px 16px 30px}
@media (max-width:760px){.grid,.welcome{grid-template-columns:1fr}.facts{grid-template-columns:1fr 1fr 1fr}}
</style></head><body>
<header class="hero"><div class="wrap">
  <div class="top">
    <div class="logo"><span class="mark"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M8.5 12.5l2.5 2.5 4.5-5"/></svg></span>University Portal</div>
    <span class="spacer"></span>
    {% if not study %}<a class="chip" href="{{ dashboard }}" target="_blank" rel="noopener">Security dashboard ↗</a>{% endif %}
    <span class="chip">Test environment</span>
  </div>
  <h1>{{ title }}</h1><p>{{ subtitle }}</p>
</div></header>
<main class="wrap">{{ body|safe }}</main>
<footer>Single Sign-On via Keycloak (OpenID Connect){% if not study %} · Adaptive MFA research prototype{% endif %}</footer>
</body></html>"""

ICONS = {
    "static": '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
    "adaptive": '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M8 13l2.5-3 2.5 2 3-4"/></svg>',
}

CHOOSER = """
<div class="grid">
{% for r in realms %}{% set s = systems[r] %}
  <section class="card {{ s.accent }}">
    <div class="bar"></div>
    <div class="head"><div class="icon">{{ icons[r]|safe }}</div>
      <div><h2>{{ names[r] }}</h2><p class="tag">{{ s.tagline if not study else "Sign in to continue to the portal." }}</p></div></div>
    {% if not study %}
    <ol class="steps">{% for st in s.steps %}<li>{{ st }}</li>{% endfor %}</ol>
    {% if r == "adaptive" %}<div class="bands" aria-hidden="true"><i class="l"></i><i class="m"></i><i class="h"></i><i class="c"></i></div>
    <div class="bandlab"><span>0–29 password only</span><span>30–59 + code</span><span>60–84 strong MFA</span><span>85+ block</span></div>{% endif %}
    <div class="facts">{% for k, v in s.facts %}<div class="fact"><b>{{ v }}</b><span>{{ k }}</span></div>{% endfor %}</div>
    {% else %}<div style="flex:1;min-height:20px"></div>{% endif %}
    <div class="actions">
      <a class="btn primary" href="{{ url_for('login', realm=r, task=task) }}">Sign in</a>
      <a class="btn ghost" href="{{ url_for('register', realm=r) }}">Create account</a>
    </div>
  </section>
{% endfor %}
</div>
{% if not study %}<div class="note"><h3>New users</h3>
Choose <b>Create account</b> on a system to register yourself. At your first sign-in you set up a one-time-code app
(both systems) and, on the adaptive system, a passkey (Windows Hello, phone or security key), which is used only when a sign-in looks risky.
Administrators can also create accounts in the Keycloak admin console.</div>{% endif %}
"""

WELCOME = """
<div class="welcome">
  <section class="card {{ accent }}"><div class="bar"></div>
    <div class="head"><div class="icon">{{ icon|safe }}</div><div><h2>Welcome, {{ user }}</h2>
      <p class="tag">Signed in with {{ name }}</p></div></div>
    <dl class="kv"><dt>Sign-in took</dt><dd>{{ elapsed }} s</dd><dt>Session</dt><dd>Single Sign-On: other portal apps open without signing in again</dd></dl>
    <div class="actions" style="margin-top:auto"><a class="btn primary" href="{{ url_for('logout', realm=realm) }}">Sign out</a></div>
    {% if away_s %}<p class="muted" style="font-size:12.5px;margin:12px 0 0">For your security, you are signed out automatically
      after {{ away_min }} minutes away from the portal.</p>
    <script>
    (() => {
      // Away = this tab hidden, or another window / app in front. After the limit: sign out.
      const LIMIT = {{ away_s }} * 1000, OUT = "{{ url_for('logout', realm=realm, reason='away') }}";
      let since = null, timer = null;
      const away = () => document.hidden || !document.hasFocus();
      const out = () => location.replace(OUT);
      function check() {
        if (away()) {
          if (since === null) { since = Date.now(); timer = setTimeout(out, LIMIT); }
        } else {
          if (since !== null && Date.now() - since >= LIMIT) return out();   // timers can be delayed in background tabs
          since = null; clearTimeout(timer);
        }
      }
      document.addEventListener("visibilitychange", check);
      addEventListener("focus", check); addEventListener("blur", check);
      check();
      // While the user is here, tell the server they are still present (the server signs out stale sessions).
      setInterval(() => {
        if (away()) return;
        fetch("{{ url_for('ping') }}", { credentials: "same-origin", cache: "no-store" })
          .then(r => { if (r.status !== 204) out(); }).catch(() => {});
      }, 60000);
    })();
    </script>{% endif %}
  </section>
  {% if risk %}
  <section class="card adaptive"><div class="bar"></div>
    <div class="muted" style="font-size:13px">Risk assessment of this sign-in</div>
    <div style="display:flex;align-items:flex-end;gap:12px;margin-top:6px"><span class="big">{{ risk.score_txt }}</span><span class="muted">/ 100</span>
      <span class="spacer" style="flex:1"></span><span class="lvl"><span class="dot" style="background:{{ risk.color }}"></span>{{ risk.level }}</span></div>
    <div class="meter"><i style="width:{{ risk.width }}%;background:{{ risk.color }}"></i></div>
    <div><b>{{ risk.decision }}</b></div>
    {% if risk.reasons %}<ul class="reasons">{% for r in risk.reasons %}<li>{{ r }}</li>{% endfor %}</ul>
    {% else %}<p class="muted" style="margin:8px 0 0">No risk factors: this looks like your usual sign-in.</p>{% endif %}
  </section>
  {% endif %}
</div>
"""

DECISION = {"allow": "Password only: low risk, no second factor needed",
            "step_up": "One-time code required: medium risk",
            "strong_mfa": "Passkey required: high risk", "deny": "Blocked: critical risk"}
COLOR = {"LOW": "var(--good)", "MEDIUM": "var(--warning)", "HIGH": "var(--high)", "CRITICAL": "var(--crit-level)"}


def page(title, subtitle, body):
    return render_template_string(PAGE, title=title, subtitle=subtitle, body=body, study=STUDY_MODE,
                                  dashboard=DASHBOARD_URL)


def last_risk(username):
    """Latest risk decision for this user from the risk engine (adaptive realm only)."""
    if STUDY_MODE or not RISK_AUTH:
        return None
    try:
        req = urllib.request.Request(
            f"{RISK_URL}/api/decisions?" + urllib.parse.urlencode({"username": username, "hours": 1, "limit": 1}),
            headers={"Authorization": "Basic " + base64.b64encode(RISK_AUTH.encode()).decode()})
        with urllib.request.urlopen(req, timeout=3) as r:
            rows = json.loads(r.read())["decisions"]
    except Exception:   # the portal must work even if the risk engine is unreachable
        return None
    if not rows:
        return None
    d = rows[0]
    return {"score_txt": f"{d['score']:g}", "width": max(2, min(100, d["score"])), "level": d["level"],
            "color": COLOR.get(d["level"], "var(--muted)"), "decision": DECISION.get(d["action"], d["action"]),
            "reasons": [r for r in d["reasons"] if not r.startswith(("strong MFA required", "blocked:"))]}


def _sign_out(realm, reason=""):
    """End the portal session and the Keycloak single sign-on session."""
    idt = session.pop("id_token", None)
    session.pop("user", None)
    session.pop("last_seen", None)
    if reason == "away":
        session["notice"] = "away"   # shown on the portal page after Keycloak sends the browser back
    q = urllib.parse.urlencode({"post_logout_redirect_uri": APP_URL + "/", "id_token_hint": idt or "",
                                "client_id": CLIENT_ID})
    return redirect(f"{KC_PUBLIC}/realms/{realm}/protocol/openid-connect/logout?{q}")


@app.before_request
def away_check():
    """Server side of the away timer: covers a closed browser or a page whose timer could not run."""
    user = session.get("user")
    if not user or not AWAY_S or request.endpoint in ("logout", "callback", "static"):
        return None
    now = time.time()
    if now - session.get("last_seen", now) > AWAY_S:
        if request.endpoint == "ping":
            session.pop("user", None)
            return "", 401
        return _sign_out(user["realm"], "away")
    session["last_seen"] = now
    return None


@app.get("/ping")
def ping():
    return ("", 204) if session.get("user") else ("", 401)


@app.get("/")
def index():
    task = request.args.get("task", "")
    user = session.get("user")
    if user:
        realm = user["realm"]
        body = render_template_string(WELCOME, user=user["name"], name=label(realm), realm=realm,
                                      accent=SYSTEMS[realm]["accent"], icon=ICONS[realm],
                                      elapsed=user.get("elapsed", "?"),
                                      risk=last_risk(user["name"]) if realm == "adaptive" else None,
                                      away_s=AWAY_S, away_min=f"{AWAY_S / 60:g}")
        return page("You are signed in", "Your Single Sign-On session is active.", body)
    names = {r: label(r) for r in ORDER}
    realms = ("adaptive", "static") if STUDY_MODE else ORDER   # study mode: A before B
    body = render_template_string(CHOOSER, realms=realms, systems=SYSTEMS, names=names, icons=ICONS,
                                  task=task, study=STUDY_MODE)
    if session.pop("notice", None) == "away":
        body = ('<div class="note"><h3>You were signed out</h3>For your security, you were signed out after '
                f'{AWAY_S / 60:g} minutes away from the portal. Sign in again to continue.</div>') + body
    if STUDY_MODE:
        return page("Sign in to the University Portal", "Choose the sign-in system your session leader tells you to use.", body)
    return page("Two ways to secure Single Sign-On",
                "Compare static MFA, which asks everyone for a code every time, with adaptive risk-based MFA, "
                "which only asks when a sign-in looks unusual.", body)


def _start(realm, endpoint, task):
    state = secrets.token_urlsafe(16)
    session.update(state=state, start=time.time(), task=task)
    q = urllib.parse.urlencode({"client_id": CLIENT_ID, "response_type": "code", "scope": "openid",
                                "redirect_uri": f"{APP_URL}/callback/{realm}", "state": state})
    return redirect(f"{KC_PUBLIC}/realms/{realm}/protocol/openid-connect/{endpoint}?{q}")


@app.get("/login/<realm>")
def login(realm):
    if realm not in SYSTEMS:
        return "unknown realm", 404
    return _start(realm, "auth", request.args.get("task", ""))


@app.get("/register/<realm>")
def register(realm):
    """Keycloak's self-registration page; the new user is signed in afterwards."""
    if realm not in SYSTEMS:
        return "unknown realm", 404
    return _start(realm, "registrations", "registration")


@app.get("/callback/<realm>")
def callback(realm):
    if realm not in SYSTEMS:
        return "unknown realm", 404
    if request.args.get("state") != session.get("state") or "code" not in request.args:
        body = '<div class="note"><h3>Sign-in was not completed</h3><a class="btn ghost" href="/">Back to the portal</a></div>'
        return page("Sign-in not completed", "Please try again.", body), 400
    elapsed = time.time() - session.get("start", time.time())
    data = urllib.parse.urlencode({"grant_type": "authorization_code", "code": request.args["code"],
                                   "redirect_uri": f"{APP_URL}/callback/{realm}",
                                   "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}).encode()
    base = f"{KC_INTERNAL}/realms/{realm}/protocol/openid-connect"
    with urllib.request.urlopen(f"{base}/token", data) as r:
        tok = json.loads(r.read())
    req = urllib.request.Request(f"{base}/userinfo", headers={"Authorization": f"Bearer {tok['access_token']}"})
    with urllib.request.urlopen(req) as r:
        info = json.loads(r.read())
    username = info.get("preferred_username", "?")
    session["user"] = {"name": username, "realm": realm, "elapsed": round(elapsed, 1)}
    session["id_token"] = tok.get("id_token")
    session["last_seen"] = time.time()
    LOG.parent.mkdir(parents=True, exist_ok=True)
    new = not LOG.exists()
    with open(LOG, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["ts", "realm", "username", "task", "login_time_s"])
        w.writerow([round(time.time(), 1), realm, username, session.get("task", ""), round(elapsed, 2)])
    return redirect(url_for("index"))


@app.get("/logout/<realm>")
def logout(realm):
    if realm not in SYSTEMS:
        return "unknown realm", 404
    return _sign_out(realm, request.args.get("reason", ""))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
