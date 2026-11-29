"""Unit tests for the risk engine and HTTP service.  Run: python -m unittest -v"""
import base64
import json
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from risk_engine import EventStore, GeoResolver, RiskEngine, load_config
from risk_engine.engine import ALLOW, DENY, STEP_UP, STRONG_MFA, CRITICAL, HIGH, LOW, MEDIUM, LoginContext, StaticPolicy
from risk_engine.server import RiskService, make_handler

ROWS = [
    {"cidr": "10.0.0.0/16", "country": "KE", "city": "Nairobi", "lat": -1.286, "lon": 36.817, "tz_offset": 3, "category": "residential"},
    {"cidr": "10.1.0.0/16", "country": "KE", "city": "Mombasa", "lat": -4.043, "lon": 39.668, "tz_offset": 3, "category": "residential"},
    {"cidr": "10.7.0.0/16", "country": "GB", "city": "London", "lat": 51.507, "lon": -0.128, "tz_offset": 0, "category": "residential"},
    {"cidr": "172.16.7.0/24", "country": "GB", "city": "London", "lat": 51.507, "lon": -0.128, "tz_offset": 0, "category": "hosting"},
    {"cidr": "192.168.60.0/24", "country": "RU", "city": "Moscow", "lat": 55.756, "lon": 37.617, "tz_offset": 3, "category": "malicious"},
]
DAY = 86400
T = 1_772_409_600 + 6 * 3600   # 09:00 local in Nairobi (UTC+3)


_open_stores = []


def make_engine(**over):
    store = EventStore()
    _open_stores.append(store)
    e = RiskEngine(load_config(**over), store, GeoResolver(ROWS))
    for d in range(10):   # 10 days of normal history: Nairobi, laptop, ~09:00-10:00
        e.record(LoginContext("alice", "10.0.0.5", "dev-laptop", "Chrome", "Windows"), "success", T - (d + 1) * DAY + (d % 2) * 3600)
    return e


class EngineTests(unittest.TestCase):
    def tearDown(self):
        while _open_stores:
            _open_stores.pop().close()

    def test_points_must_sum_to_100(self):
        with self.assertRaises(ValueError):
            load_config(weights={"ip_reputation": 50, "geolocation": 50, "device": 50,
                                 "time_of_access": 0, "failed_logins": 0})
        with self.assertRaises(ValueError):
            load_config(block_score=50)   # below the HIGH threshold

    def test_default_points_and_bands(self):
        c = load_config()
        self.assertEqual(c.weights, {"ip_reputation": 15, "geolocation": 25, "device": 25,
                                     "time_of_access": 10, "failed_logins": 25})
        e = make_engine()
        for r, lv in [(0, LOW), (29.9, LOW), (30, MEDIUM), (59.9, MEDIUM), (60, HIGH), (84.9, HIGH),
                      (85, CRITICAL), (100, CRITICAL)]:
            self.assertEqual(e.level_for(r), lv, r)

    def test_routine_login_is_low_and_allowed(self):
        a = make_engine().assess(LoginContext("alice", "10.0.0.9", "dev-laptop", "Chrome", "Windows"), T)
        self.assertEqual((a.level, a.action), (LOW, ALLOW))
        self.assertAlmostEqual(a.score, 0.0)

    def test_new_device_alone_is_25_points_low(self):
        a = make_engine().assess(LoginContext("alice", "10.0.0.9", "dev-new", "Firefox", "Linux"), T)
        self.assertAlmostEqual(a.score, 25)
        self.assertEqual((a.level, a.action), (LOW, ALLOW))

    def test_new_device_from_new_network_steps_up(self):
        # new device 25 + unfamiliar network 15 + new city 0.4 x 25 = 50 -> MEDIUM (password + OTP)
        a = make_engine().assess(LoginContext("alice", "10.1.0.9", "dev-new", "Firefox", "Linux"), T)
        self.assertAlmostEqual(a.score, 50)
        self.assertEqual((a.level, a.action), (MEDIUM, STEP_UP))
        self.assertTrue(any("unfamiliar network 10.1.0.0/16" in r for r in a.reasons))

    def test_new_user_steps_up(self):
        # cold start: unfamiliar network 15 + neutral location 12.5 + new device 25 = 52.5
        a = make_engine().assess(LoginContext("bob", "10.0.0.9", "dev-b", "Chrome", "Windows"), T)
        self.assertAlmostEqual(a.score, 52.5)
        self.assertEqual(a.action, STEP_UP)

    def test_partial_device_depends_on_config(self):
        ctx = LoginContext("alice", "10.0.0.9", "dev-cleared", "Chrome", "Windows")
        self.assertAlmostEqual(make_engine().assess(ctx, T).score, 25)                     # final: 1.0
        self.assertAlmostEqual(make_engine(device_partial=0.5).assess(ctx, T).score, 12.5)

    def test_domestic_new_city_alone_is_allowed(self):
        # unfamiliar network 15 + new city 10 = 25 -> LOW
        a = make_engine().assess(LoginContext("alice", "10.1.0.9", "dev-laptop", "Chrome", "Windows"), T)
        self.assertAlmostEqual(a.signals["geolocation"], 0.4)
        self.assertAlmostEqual(a.score, 25)
        self.assertEqual(a.action, ALLOW)

    def test_high_risk_without_attack_signs_needs_strong_mfa(self):
        # hosting IP (unfamiliar) 15 + new country 20 + new device 25 + unusual hour 10 (06:00 London)
        # = 70 -> HIGH, but no clear sign of attack -> strong MFA
        a = make_engine().assess(LoginContext("alice", "172.16.7.9", "dev-x", "Chrome", "Windows"), T)
        self.assertAlmostEqual(a.score, 70)
        self.assertEqual((a.level, a.action), (HIGH, STRONG_MFA))
        self.assertIn("strong MFA required", a.reasons)

    def test_middle_ground_new_device_needs_code(self):
        ctx = LoginContext("alice", "10.0.0.9", "dev-new", "Firefox", "Linux")   # only the device is new: 25 pts
        self.assertEqual(make_engine().assess(ctx, T).action, ALLOW)            # final model
        a = make_engine(step_up_new_device=True).assess(ctx, T)                 # middle-ground policy
        self.assertEqual((a.level, a.action, a.score), (MEDIUM, STEP_UP, 25))
        self.assertIn("new device: one-time code required", a.reasons)
        known = LoginContext("alice", "10.0.0.9", "dev-laptop", "Chrome", "Windows")
        self.assertEqual(make_engine(step_up_new_device=True).assess(known, T).action, ALLOW)

    def test_impossible_travel_is_blocked(self):
        e = make_engine()
        e.record(LoginContext("alice", "10.0.0.9", "dev-laptop", "Chrome", "Windows"), "success", T)
        a = e.assess(LoginContext("alice", "10.7.0.9", "dev-x", "Chrome", "Windows"), T + 1800)
        self.assertEqual(a.signals["geolocation"], 1.0)
        # IP 15 + location 25 + device 25 + unusual hour 10 (06:30 in London) = 75
        self.assertAlmostEqual(a.score, 75)
        self.assertEqual((a.level, a.action), (CRITICAL, DENY))   # HIGH score + attack sign
        self.assertIn("blocked: impossible travel", a.reasons)

    def test_vpn_refinement_softens_travel_after_a_vpn_sign_in(self):
        # 23:00 sign-in through a London VPN exit, then home in Nairobi at midnight after clearing
        # cookies: location 25 + device 25 + unusual hour 10 = 60 (the simulated user33 case).
        for soft, level, action in [(False, CRITICAL, DENY), (True, HIGH, STRONG_MFA)]:
            e = make_engine(travel_soft_after_vpn=soft)
            e.record(LoginContext("alice", "172.16.7.9", "dev-laptop", "Chrome", "Windows"), "success", T + 14 * 3600)
            a = e.assess(LoginContext("alice", "10.0.0.9", "dev-new", "Chrome", "Windows"), T + 15 * 3600)
            self.assertEqual((a.signals["geolocation"], a.score), (1.0, 60))      # still scored
            self.assertEqual((a.level, a.action), (level, action), soft)
        # From a residential network the refinement changes nothing: still blocked.
        e = make_engine(travel_soft_after_vpn=True)
        e.record(LoginContext("alice", "10.0.0.9", "dev-laptop", "Chrome", "Windows"), "success", T)
        self.assertEqual(e.assess(LoginContext("alice", "10.7.0.9", "dev-x", "Chrome", "Windows"), T + 1800).action, DENY)

    def test_malicious_ip_new_device_new_country_denied(self):
        a = make_engine().assess(LoginContext("alice", "192.168.60.7", "dev-bot", "Chrome", "Linux"), T)
        self.assertEqual((a.level, a.action), (CRITICAL, DENY))
        self.assertIn("blocked: malicious IP", a.reasons)

    def test_failures_raise_risk(self):
        e = make_engine()
        ctx = LoginContext("alice", "10.0.0.9", "dev-laptop", "Chrome", "Windows")
        for i in range(3):
            e.record(ctx, "fail_password", T - 60 + i)
        a = e.assess(ctx, T)
        self.assertEqual(a.signals["failed_logins"], 1.0)
        self.assertAlmostEqual(a.score, 25)

    def test_ip_spraying_many_accounts(self):
        # failures 25 + IP 15 + new country 20 + new device 25 + unusual hour 10 = 95 -> blocked (score >= 85)
        e = make_engine()
        for i in range(5):
            e.record(LoginContext(f"u{i}", "172.16.7.3", "d", "Chrome", "Linux"), "fail_password", T - 100 + i)
        ctx = LoginContext("alice", "172.16.7.3", "d", "Chrome", "Linux")
        a = e.assess(ctx, T)
        self.assertEqual(a.signals["failed_logins"], 1.0)
        self.assertAlmostEqual(a.score, 95)
        self.assertEqual((a.level, a.action), (CRITICAL, DENY))
        self.assertIn("blocked: score >= 85", a.reasons)
        # with the block score raised to 100 the same login only needs strong MFA
        e2 = make_engine(block_score=100)
        for i in range(5):
            e2.record(LoginContext(f"u{i}", "172.16.7.3", "d", "Chrome", "Linux"), "fail_password", T - 100 + i)
        a2 = e2.assess(ctx, T)
        self.assertEqual((a2.level, a2.action), (HIGH, STRONG_MFA))

    def test_unusual_hour(self):
        a = make_engine().assess(LoginContext("alice", "10.0.0.9", "dev-laptop", "Chrome", "Windows"), T + 12 * 3600)
        self.assertEqual(a.signals["time_of_access"], 1.0)
        self.assertAlmostEqual(a.score, 10)

    def test_static_policy_always_steps_up(self):
        a = StaticPolicy(make_engine()).decide(LoginContext("alice", "10.0.0.9", "dev-laptop", "Chrome", "Windows"), T)
        self.assertEqual(a.action, STEP_UP)

    def test_blocked_device_is_denied_and_unblock_restores(self):
        e = make_engine()
        ctx = LoginContext("alice", "10.0.0.9", "dev-laptop", "Chrome", "Windows")
        e.store.add_block("device", "dev-laptop", "stolen laptop", T)
        a = e.assess(ctx, T)
        self.assertEqual((a.level, a.action, a.blocked, a.score), (CRITICAL, DENY, True, 100.0))
        self.assertIn("stolen laptop", a.reasons[0])
        self.assertEqual(a.signals["device"], 0.0)          # real signals kept for investigation
        self.assertEqual(StaticPolicy(e).decide(ctx, T).action, DENY)   # blocks apply to every policy
        self.assertTrue(e.store.remove_block("device", "dev-laptop"))
        self.assertEqual(e.assess(ctx, T).action, ALLOW)

    def test_blocked_ip_and_user(self):
        e = make_engine()
        e.store.add_block("ip", "10.0.0.9")
        self.assertTrue(e.assess(LoginContext("alice", "10.0.0.9", "dev-laptop", "Chrome", "Windows"), T).blocked)
        self.assertFalse(e.assess(LoginContext("alice", "10.0.0.8", "dev-laptop", "Chrome", "Windows"), T).blocked)
        e.store.add_block("user", "alice")
        self.assertTrue(e.assess(LoginContext("alice", "10.0.0.8", "dev-laptop", "Chrome", "Windows"), T).blocked)
        with self.assertRaises(ValueError):
            e.store.add_block("country", "RU")

    def test_retention_deletes_old_history_but_keeps_blocks_and_audit(self):
        store = EventStore()
        _open_stores.append(store)
        e = RiskEngine(load_config(), store, GeoResolver(ROWS))
        now = T + 200 * DAY
        e.record(LoginContext("old", "10.0.0.1", "d", "Chrome", "Windows"), "success", now - 100 * DAY)
        e.record(LoginContext("new", "10.0.0.1", "d", "Chrome", "Windows"), "success", now - 10 * DAY)
        store.add_block("user", "old", "kept", now - 100 * DAY)
        store.add_audit(ts=now - 100 * DAY, actor="admin", via="test", action="block", kind="user", value="old")
        svc = RiskService(e)                             # no retention: nothing is ever deleted
        self.assertIsNone(svc.purge_if_due(now, force=True))
        svc.retention_days = 90
        removed = svc.purge_if_due(now, force=True)      # on the test clock
        self.assertEqual(removed["events"], 1)
        self.assertEqual([r["username"] for r in store.events_for(limit=10)], ["new"])
        self.assertEqual(len(store.blocks()), 1)          # blocks and the audit trail are kept
        self.assertEqual(len(store.audit()), 1)
        self.assertIsNone(svc.purge_if_due(now + 60))     # at most once an hour
        self.assertIsNotNone(svc.purge_if_due(now + 3601))

    def test_user_agent_parsing(self):
        ctx = LoginContext.from_dict({"username": "a", "ip": "1.1.1.1", "user_agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"})
        self.assertEqual((ctx.browser, ctx.os), ("Chrome", "Windows"))


class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = RiskEngine(load_config(), EventStore(), GeoResolver(ROWS))
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(RiskService(cls.engine), "k", "pw"))
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.engine.store.close()

    def post(self, path, body, key="k"):
        req = urllib.request.Request(self.url + path, json.dumps(body).encode(),
                                     {"Content-Type": "application/json", "X-Api-Key": key})
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read())

    def test_assess_then_event_records_history(self):
        body = {"username": "bob", "ip": "10.0.0.4", "device_id": "d1",
                "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0"}
        r = self.post("/assess", body)
        self.assertIn(r["level"], (LOW, MEDIUM, HIGH, CRITICAL))
        self.assertEqual(self.post("/event", {"username": "bob", "ip": "10.0.0.4", "type": "LOGIN"})["outcome"], "success")
        self.assertEqual(self.engine.store.known_devices("bob", 9e12)[0][0], "d1")

    def test_password_failure_without_assessment(self):
        r = self.post("/event", {"username": "carol", "ip": "10.0.0.8", "type": "LOGIN_ERROR"})
        self.assertEqual(r["outcome"], "fail_password")

    def test_api_key_required(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.post("/assess", {"username": "x", "ip": "10.0.0.1"}, key="wrong")
        self.assertEqual(cm.exception.code, 401)
        cm.exception.close()

    # ---- dashboard
    def dash(self, path, body=None, auth="admin:pw", xrw="dashboard"):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
        if xrw:
            headers["X-Requested-With"] = xrw
        req = urllib.request.Request(self.url + path, None if body is None else json.dumps(body).encode(), headers)
        with urllib.request.urlopen(req) as r:
            raw = r.read()
            return raw if r.headers.get_content_type() == "text/html" else json.loads(raw)

    def assert_http_error(self, code, *args, **kw):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.dash(*args, **kw)
        self.assertEqual(cm.exception.code, code)
        cm.exception.close()

    def test_dashboard_requires_login(self):
        with urllib.request.urlopen(self.url + "/dashboard") as r:   # signed out -> sign-in page
            self.assertTrue(r.url.endswith("/login"))
            self.assertIn(b'action="/login"', r.read())
        with urllib.request.urlopen(self.url + "/") as r:            # root goes to the dashboard
            self.assertTrue(r.url.endswith("/login"))
        self.assert_http_error(401, "/api/summary", auth="admin:wrong")
        self.assert_http_error(401, "/api/summary", auth=None)
        self.assertIn(b"RiskGate Dashboard", self.dash("/dashboard"))

    def test_form_sign_in_session_and_sign_out(self):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect)

        def post_login(pw):
            req = urllib.request.Request(self.url + "/login",
                                         urllib.parse.urlencode({"username": "admin", "password": pw}).encode())
            try:
                return opener.open(req)
            except urllib.error.HTTPError as e:
                return e

        bad = post_login("nope")
        self.assertEqual(bad.code, 401)
        self.assertIn(b"Wrong username or password", bad.read())
        bad.close()
        ok = post_login("pw")
        self.assertEqual((ok.code, ok.headers["Location"]), (302, "/dashboard"))
        cookie = ok.headers["Set-Cookie"].split(";")[0]
        ok.close()
        self.assertIn("HttpOnly", ok.headers["Set-Cookie"])
        req = urllib.request.Request(self.url + "/api/summary?hours=1", headers={"Cookie": cookie})
        with urllib.request.urlopen(req) as r:
            self.assertIn("total", json.loads(r.read()))
        forged = cookie.rsplit("|", 1)[0] + "|" + "0" * 64
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(urllib.request.Request(self.url + "/api/summary", headers={"Cookie": forged}))
        self.assertEqual(cm.exception.code, 401)
        cm.exception.close()
        try:
            opener.open(self.url + "/logout")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 302)
            self.assertIn("Max-Age=0", e.headers["Set-Cookie"])
            e.close()

    def test_dashboard_post_needs_csrf_header(self):
        self.assert_http_error(403, "/api/blocks", {"kind": "ip", "value": "10.9.9.9"}, xrw=None)
        self.assert_http_error(400, "/api/blocks", {"kind": "country", "value": "RU"})

    def test_block_via_api_denies_next_login(self):
        body = {"username": "dave", "ip": "10.0.0.20", "device_id": "dev-evil", "user_agent": "Firefox/131.0 (X11; Linux)"}
        self.assertNotEqual(self.post("/assess", body)["action"], "deny")
        self.dash("/api/blocks", {"kind": "device", "value": "dev-evil", "reason": "test"})
        self.assertIn("dev-evil", [b["value"] for b in self.dash("/api/blocks")["blocks"]])
        r = self.post("/assess", body)
        self.assertEqual((r["level"], r["action"], r["blocked"]), (CRITICAL, "deny", True))
        ent = self.dash("/api/entity?kind=device&value=dev-evil")
        self.assertEqual(ent["block"]["reason"], "test")
        self.assertEqual(ent["total"], 2)
        self.assertEqual(ent["decisions"][0]["outcome"], "denied")
        self.assertTrue(self.dash("/api/unblock", {"kind": "device", "value": "dev-evil"})["removed"])
        self.assertFalse(self.post("/assess", body)["blocked"])

    def test_decisions_get_outcome_and_summary(self):
        body = {"username": "erin", "ip": "10.0.0.30", "device_id": "dev-e"}
        self.post("/assess", body)
        self.post("/event", {"username": "erin", "ip": "10.0.0.30", "type": "LOGIN"})
        rows = self.dash("/api/decisions?username=erin")["decisions"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["outcome"], "success")
        self.assertEqual(self.dash("/api/decisions?q=erin&level=" + rows[0]["level"])["decisions"][0]["id"], rows[0]["id"])
        s = self.dash("/api/summary?hours=1")
        self.assertGreaterEqual(s["total"], 1)
        self.assertEqual(sum(s["levels"].values()), s["total"])
        self.assertEqual(sum(sum(b[k] for k in ("LOW", "MEDIUM", "HIGH", "CRITICAL")) for b in s["timeline"]), s["total"])
        self.assertEqual(sum(s["score_hist"]), s["total"])
        self.assertAlmostEqual(sum(s["signal_contribution"].values()), s["avg_unblocked_score"], delta=0.01)

    def test_audit_trail_records_block_and_unblock(self):
        self.dash("/api/blocks", {"kind": "ip", "value": "10.9.8.7", "reason": "audit test"})
        self.dash("/api/unblock", {"kind": "ip", "value": "10.9.8.7"})
        log = [a for a in self.dash("/api/audit")["audit"] if a["value"] == "10.9.8.7"]
        self.assertEqual([a["action"] for a in log], ["unblock", "block"])           # newest first
        self.assertEqual({(a["actor"], a["via"]) for a in log}, {("admin", "api")})
        self.assertEqual(log[1]["reason"], "audit test")

    def test_policy_is_shown_read_only(self):
        self.assert_http_error(401, "/api/policy", auth=None)
        p = self.dash("/api/policy")
        self.assertEqual(p["config"]["weights"], self.engine.cfg.weights)
        self.assertEqual((p["config"]["low_threshold"], p["config"]["high_threshold"]), (30, 60))
        self.assertEqual(p["signals"], ["ip_reputation", "geolocation", "device", "time_of_access", "failed_logins"])
        self.assert_http_error(404, "/api/policy", {"low_threshold": 0.9})   # no way to change it
        self.assertEqual(self.engine.cfg.low_threshold, 30)

    def test_dashboard_disabled_without_password(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(RiskService(self.engine), "k"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/dashboard")
            self.assertEqual(cm.exception.code, 404)
            cm.exception.close()
        finally:
            srv.shutdown()
            srv.server_close()


class AlertAndNotificationTests(unittest.TestCase):
    """Dashboard notifications for blocked sign-ins and "Was this you?" alerts for new devices."""

    def setUp(self):
        self.engine = make_engine()                      # alice: 10 days at home on dev-laptop
        self.service = RiskService(self.engine)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.service, "k", "pw"))
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        while _open_stores:
            _open_stores.pop().close()

    def call(self, path, body=None, form=None, headers=None):
        h = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode(), "X-Requested-With": "dashboard",
             "X-Api-Key": "k", "Content-Type": "application/json", **(headers or {})}
        data = json.dumps(body).encode() if body is not None else None
        if form is not None:
            data, h["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, data, h)) as r:
                raw = r.read()
                return r.status, (raw.decode() if r.headers.get_content_type() == "text/html" else json.loads(raw))
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            e.close()
            return e.code, raw

    def sign_in(self, ip, device, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0", email="alice@lab.test"):
        a = self.call("/assess", {"username": "alice", "ip": ip, "device_id": device, "user_agent": ua, "email": email})[1]
        ev = None if a["action"] == "deny" else self.call("/event", {"username": "alice", "ip": ip, "type": "LOGIN"})[1]
        return a, ev

    def test_blocked_malicious_ip_notifies_dashboard_and_merges_repeats(self):
        self.assertEqual(self.call("/api/notifications")[1]["unread"], 0)
        for _ in range(2):
            a, _ = self.sign_in("192.168.60.7", "dev-bot")
            self.assertEqual(a["action"], "deny")
        n = self.call("/api/notifications")[1]
        self.assertEqual(n["unread"], 1)                          # repeats within 10 minutes are merged
        note = n["notifications"][0]
        self.assertEqual((note["kind"], note["severity"], note["count"]), ("malicious_ip", "high", 2))
        self.assertIn("Malicious IP blocked: 192.168.60.7", note["title"])
        self.assertIn("alice", note["detail"])
        self.assertEqual(self.call("/api/notifications/read", {})[1]["marked"], 1)
        self.assertEqual(self.call("/api/notifications")[1]["unread"], 0)

    def test_blocked_device_notifies_dashboard(self):
        self.call("/api/blocks", {"kind": "device", "value": "dev-laptop", "reason": "stolen laptop"})
        a, _ = self.sign_in("10.0.0.9", "dev-laptop")
        self.assertTrue(a["blocked"])
        note = self.call("/api/notifications")[1]["notifications"][0]
        self.assertEqual((note["kind"], note["severity"]), ("blocklist", "high"))
        self.assertIn("Blocked device tried to sign in again", note["title"])

    def test_new_device_alert_mail_and_not_me_blocks_the_device(self):
        a, ev = self.sign_in("10.0.0.9", "dev-phone", ua="Mozilla/5.0 (Linux; Android 14) Chrome/130.0")
        self.assertIn(a["action"], ("allow", "step_up"))         # new device (+ unusual hour on the real clock) ...
        alert_id = ev["device_alert"]                             # ... and the user is asked "Was this you?"
        for _ in range(50):
            if self.service.mailer.sent:
                break
            time.sleep(0.05)
        mail = self.service.mailer.sent[0]
        self.assertEqual(mail["To"], "alice@lab.test")
        link = self.service.mailer.link(alert_id)
        self.assertIn(link, mail.get_body(("plain",)).get_content())
        path = link[len("http://localhost:8090"):]
        code, page = self.call(path)
        self.assertEqual(code, 200)
        self.assertIn("Was this you?", page)
        self.assertIn("Android", page)
        self.assertEqual(self.call(f"/security/notice/{alert_id}?t=forged")[0], 403)
        token = path.split("t=")[1]
        code, page = self.call(f"/security/notice/{alert_id}", form={"t": token, "answer": "no"})
        self.assertIn("That device has been blocked", page)
        self.assertEqual(self.engine.store.find_block(device_id="dev-phone")["kind"], "device")
        self.assertEqual(self.engine.store.audit()[0]["via"], "new-device alert")
        note = self.call("/api/notifications")[1]["notifications"][0]
        self.assertEqual((note["kind"], note["severity"]), ("user_report", "high"))
        self.assertEqual(self.sign_in("10.0.0.9", "dev-phone")[0]["action"], "deny")   # the attacker is out
        self.assertFalse(self.service.answer_device_alert(alert_id, "yes")["changed"])   # answered once only

    def test_no_alert_for_known_device_or_first_ever_sign_in(self):
        self.assertNotIn("device_alert", self.sign_in("10.0.0.9", "dev-laptop")[1])
        r = self.call("/assess", {"username": "newbie", "ip": "10.0.0.20", "device_id": "n1", "email": "n@lab.test"})[1]
        self.assertNotEqual(r["action"], "deny")
        self.assertNotIn("device_alert", self.call("/event", {"username": "newbie", "ip": "10.0.0.20", "type": "LOGIN"})[1])
        alerts = self.call("/api/device-alerts")[1]["alerts"]
        self.assertEqual(alerts, [])

    def test_failed_signins_appear_in_logs_without_a_score(self):
        self.call("/event", {"username": "alice", "ip": "10.1.0.9", "type": "LOGIN_ERROR", "error": "invalid_user_credentials"})
        self.call("/event", {"username": "ali", "ip": "10.1.0.9", "type": "LOGIN_ERROR", "error": "user_not_found"})
        _, plain = self.call("/api/decisions?hours=1")
        self.assertEqual(plain["decisions"], [])                       # old behaviour without failed=1
        _, logs = self.call("/api/decisions?hours=1&failed=1")
        rows = {r["username"]: r for r in logs["decisions"]}
        self.assertEqual(rows["alice"]["outcome"], "fail_password")
        self.assertEqual(rows["ali"]["outcome"], "unknown_user")
        self.assertIsNone(rows["ali"]["score"])
        self.assertEqual(rows["ali"]["reasons"], ["Unknown user (no such account)"])
        self.assertEqual(rows["ali"]["city"], "Mombasa")
        _, only = self.call("/api/decisions?hours=1&failed=1&outcome=unknown_user")
        self.assertEqual([r["username"] for r in only["decisions"]], ["ali"])
        _, lvl = self.call("/api/decisions?hours=1&failed=1&level=HIGH")
        self.assertEqual(lvl["decisions"], [])                         # unscored rows have no level
        # A failure after the risk step is a failed second factor, not a password failure.
        self.call("/assess", {"username": "alice", "ip": "10.1.0.9", "device_id": "dev-laptop"})
        self.call("/event", {"username": "alice", "ip": "10.1.0.9", "type": "LOGIN_ERROR", "error": "invalid_user_credentials"})
        self.assertEqual(len(self.service.store.failed_logins()), 2)

    def test_many_failed_signins_from_one_ip_raise_one_notification(self):
        for user in ("ali", "omar"):
            self.call("/event", {"username": user, "ip": "10.7.0.4", "type": "LOGIN_ERROR", "error": "user_not_found"})
        self.assertEqual(self.service.store.notifications()["notifications"], [])
        for user in ("hassan", "zara"):
            self.call("/event", {"username": user, "ip": "10.7.0.4", "type": "LOGIN_ERROR", "error": "user_not_found"})
        items = self.service.store.notifications()["notifications"]
        self.assertEqual(len(items), 1)                                # merged, with a count
        self.assertEqual(items[0]["kind"], "failed_logins")
        self.assertEqual(items[0]["count"], 2)
        self.assertIn("4 failed sign-ins on 4 account names", items[0]["detail"])


if __name__ == "__main__":
    unittest.main()


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


class OidcSignInTests(unittest.TestCase):
    """Dashboard sign-in through Keycloak (adaptive realm), against a fake token endpoint."""
    ISSUER = "http://kc.test/realms/adaptive"

    @classmethod
    def setUpClass(cls):
        from http.server import BaseHTTPRequestHandler
        issuer = cls.ISSUER
        cls.token_requests = []

        class FakeKeycloak(BaseHTTPRequestHandler):
            def do_POST(self):
                form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
                cls.token_requests.append(form)
                roles = {"code-admin": ["risk-admin", "default-roles"], "code-user": ["default-roles"]}
                code = form["code"][0]
                if code not in roles or form.get("client_secret") != ["s3cret"] or "code_verifier" not in form:
                    self.send_response(400); self.end_headers(); return
                claims = {"iss": issuer, "azp": "risk-dashboard", "exp": time.time() + 300,
                          "preferred_username": code.split("-")[1] + "1", "realm_access": {"roles": roles[code]}}
                body = json.dumps({"access_token": f"{_b64({'alg': 'none'})}.{_b64(claims)}.sig",
                                   "id_token": "idtok"}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        cls.kc = ThreadingHTTPServer(("127.0.0.1", 0), FakeKeycloak)
        threading.Thread(target=cls.kc.serve_forever, daemon=True).start()
        cls.engine = RiskEngine(load_config(), EventStore(), GeoResolver(ROWS))
        oidc = {"issuer": issuer, "internal": f"http://127.0.0.1:{cls.kc.server_address[1]}/realms/adaptive",
                "client_id": "risk-dashboard", "secret": "s3cret", "public_url": "http://dash.test", "role": "risk-admin"}
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(RiskService(cls.engine), "k", "svc-pw", "svc", oidc))
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        cls.opener = urllib.request.build_opener(NoRedirect)

    @classmethod
    def tearDownClass(cls):
        for s in (cls.srv, cls.kc):
            s.shutdown()
            s.server_close()
        cls.engine.store.close()

    def get(self, path, cookie=None, data=None):
        req = urllib.request.Request(self.url + path, data, {"Cookie": cookie} if cookie else {})
        try:
            r = self.opener.open(req)
        except urllib.error.HTTPError as e:
            r = e
        body = r.read()
        r.close()
        return r.code, r.headers, body

    def start(self):
        code, h, _ = self.get("/auth/start")
        self.assertEqual(code, 302)
        q = urllib.parse.parse_qs(urllib.parse.urlparse(h["Location"]).query)
        return h["Location"], q, h["Set-Cookie"].split(";")[0]

    def test_start_redirects_to_adaptive_realm_with_pkce(self):
        loc, q, flow = self.start()
        self.assertTrue(loc.startswith(self.ISSUER + "/protocol/openid-connect/auth?"))
        self.assertEqual(q["redirect_uri"], ["http://dash.test/auth/callback"])
        self.assertEqual(q["code_challenge_method"], ["S256"])
        self.assertTrue(flow.startswith("riskmon_flow="))

    def test_admin_gets_session_and_non_admin_is_refused(self):
        _, q, flow = self.start()
        code, h, _ = self.get(f"/auth/callback?state={q['state'][0]}&code=code-admin", flow)
        self.assertEqual((code, h["Location"]), (302, "/dashboard"))
        session = [c for c in h.get_all("Set-Cookie") if c.startswith("riskmon_session=")][0].split(";")[0]
        code, _, body = self.get("/api/me", session)
        self.assertEqual((code, json.loads(body)), (200, {"user": "admin1", "via": "adaptive-mfa"}))
        self.assertEqual(self.get("/api/summary", session)[0], 200)

        _, q, flow = self.start()
        code, _, body = self.get(f"/auth/callback?state={q['state'][0]}&code=code-user", flow)
        self.assertEqual(code, 403)
        self.assertIn(b"not a dashboard administrator", body)

    def test_forged_state_and_missing_flow_are_refused(self):
        _, q, flow = self.start()
        self.assertEqual(self.get("/auth/callback?state=forged&code=code-admin", flow)[0], 400)
        self.assertEqual(self.get(f"/auth/callback?state={q['state'][0]}&code=code-admin")[0], 400)

    def test_password_sign_in_is_off_but_service_account_works(self):
        code, _, body = self.get("/login", data=b"username=svc&password=svc-pw")
        self.assertEqual(code, 405)
        self.assertIn(b"Sign in with RiskGate", self.get("/login")[2])
        req = urllib.request.Request(self.url + "/api/me", headers={
            "Authorization": "Basic " + base64.b64encode(b"svc:svc-pw").decode()})
        with urllib.request.urlopen(req) as r:
            self.assertEqual(json.loads(r.read())["via"], "api")

    def test_logout_ends_keycloak_session(self):
        code, h, _ = self.get("/logout", "riskmon_idt=idtok")
        self.assertEqual(code, 302)
        q = urllib.parse.parse_qs(urllib.parse.urlparse(h["Location"]).query)
        self.assertTrue(h["Location"].startswith(self.ISSUER + "/protocol/openid-connect/logout?"))
        self.assertEqual((q["id_token_hint"], q["post_logout_redirect_uri"]), (["idtok"], ["http://dash.test/login"]))


class RegistrationTests(unittest.TestCase):
    """Risk-based approval of self-registered accounts (risk_engine/registration.py)."""

    def setUp(self):
        self.engine = make_engine()
        self.service = RiskService(self.engine)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.service, "k", "pw"))
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        while _open_stores:
            _open_stores.pop().close()

    def call(self, path, body=None, csrf=True):
        h = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode(), "X-Api-Key": "k",
             "Content-Type": "application/json", **({"X-Requested-With": "dashboard"} if csrf else {})}
        data = json.dumps(body).encode() if body is not None else None
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, data, h)) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            e.close()
            return e.code, raw

    def register(self, user, ip, device=None):
        return self.call("/register", {"username": user, "ip": ip, "device_id": device or f"dev-{user}",
                                       "user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0",
                                       "email": f"{user}@lab.test"})[1]

    def test_points_must_sum_to_100(self):
        from risk_engine.registration import RegistrationConfig
        with self.assertRaises(ValueError):
            RegistrationConfig(weights={"ip_reputation": 50, "ip_registrations": 50,
                                        "device_registrations": 50, "ip_failures": 0}).validate()
        RegistrationConfig().validate()

    def test_home_network_is_approved_at_once(self):
        r = self.register("newbie", "10.0.0.20")
        self.assertEqual((r["status"], r["score"]), ("approved", 0))
        self.assertEqual(self.call("/registration-status", {"username": "newbie"})[1]["status"], "approved")
        self.assertEqual(self.call("/registration-status", {"username": "nobody"})[1]["status"], "unknown")
        self.assertEqual(self.call("/api/notifications")[1]["pending_registrations"], 0)

    def test_hosting_network_waits_for_an_administrator(self):
        r = self.register("vpnuser", "172.16.7.9")
        self.assertEqual((r["status"], r["score"]), ("pending", 30))
        notes = self.call("/api/notifications")[1]
        self.assertEqual(notes["pending_registrations"], 1)
        self.assertEqual(notes["notifications"][0]["kind"], "registration_pending")
        regs = self.call("/api/registrations?status=pending")[1]["registrations"]
        self.assertEqual([x["username"] for x in regs], ["vpnuser"])
        self.assertEqual(regs[0]["category"], "hosting")

    def test_malicious_network_is_refused_and_blocklisted(self):
        r = self.register("evil", "192.168.60.7")
        self.assertEqual(r["status"], "blocked")
        self.assertIn("malicious IP", r["reasons"][-1])
        self.assertIsNotNone(self.engine.store.find_block(username="evil"))
        a = self.call("/assess", {"username": "evil", "ip": "10.0.0.20", "device_id": "dev-evil"})[1]
        self.assertEqual(a["action"], DENY)      # a later sign-in is refused at the risk step

    def test_many_sign_ups_from_one_ip_wait(self):
        statuses = [self.register(f"u{i}", "10.0.0.30")["status"] for i in range(5)]
        self.assertEqual(statuses, ["approved"] * 3 + ["pending"] * 2)   # 4th: 3 others in the hour = 30 points
        r = self.service.registrations.assess(LoginContext("later", "10.0.0.30", "dev-x"), time.time() + 3601)
        self.assertEqual(r.status, "approved")    # an hour later the burst no longer counts

    def test_one_browser_making_several_accounts_adds_points(self):
        self.register("a1", "10.0.0.40", "shared-dev")
        self.register("a2", "10.1.0.40", "shared-dev")
        r = self.register("a3", "10.7.0.40", "shared-dev")
        self.assertEqual(r["signals"]["device_registrations"], 1.0)
        self.assertEqual(r["score"], 10)

    def test_administrator_approves_or_refuses(self):
        rid = self.register("held", "172.16.7.10")["id"]
        self.assertEqual(self.call("/api/registrations/decide", {"id": rid, "decision": "approve"}, csrf=False)[0], 403)
        code, res = self.call("/api/registrations/decide", {"id": rid, "decision": "approve", "reason": "known student"})
        self.assertEqual((code, res["status"]), (200, "approved"))
        self.assertEqual(self.call("/registration-status", {"username": "held"})[1]["status"], "approved")
        self.assertEqual(self.call("/api/notifications")[1]["pending_registrations"], 0)

        rid2 = self.register("bot7", "172.16.7.11", "bot-dev")["id"]
        code, res = self.call("/api/registrations/decide", {"id": rid2, "decision": "block", "block_ip": True,
                                                             "block_device": True, "reason": "fake account"})
        self.assertEqual(res["blocked"], ["user:bot7", "ip:172.16.7.11", "device:bot-dev"])
        self.assertEqual(self.call("/registration-status", {"username": "bot7"})[1]["status"], "blocked")
        self.assertEqual(self.register("bot8", "172.16.7.11")["status"], "blocked")   # blocked IP
        actions = [a["action"] for a in self.engine.store.audit()]
        self.assertIn("approve registration", actions)
        self.assertIn("reject registration", actions)

        # Approving a refused account undoes the account block.
        self.call("/api/registrations/decide", {"id": rid2, "decision": "approve"})
        self.assertIsNone(self.engine.store.find_block(username="bot7"))
        self.assertEqual(self.call("/api/registrations/decide", {"id": rid2, "decision": "maybe"})[0], 400)
        self.assertEqual(self.call("/api/registrations/decide", {"id": 9999, "decision": "approve"})[0], 400)

    def test_register_needs_api_key(self):
        req = urllib.request.Request(self.url + "/register", json.dumps({"username": "x", "ip": "10.0.0.1"}).encode(),
                                     {"Content-Type": "application/json", "X-Api-Key": "wrong"})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req)
        self.assertEqual(cm.exception.code, 401)
        cm.exception.close()

    def test_retention_keeps_pending_registrations(self):
        self.register("old-ok", "10.0.0.50")
        self.register("old-wait", "172.16.7.12")
        removed = self.engine.store.purge_before(time.time() + 1)
        self.assertEqual(removed["registrations"], 1)
        self.assertEqual([r["username"] for r in self.engine.store.registrations()], ["old-wait"])


class LocalGeoTest(unittest.TestCase):
    def test_local_networks_override_the_generated_table(self):
        import os, tempfile
        d = tempfile.mkdtemp()
        main, local = os.path.join(d, "geo.csv"), os.path.join(d, "local.csv")
        head = "cidr,country,city,lat,lon,tz_offset,category\n"
        with open(main, "w") as f:
            f.write(head + "172.18.0.0/16,KE,Nairobi,-1.286,36.817,3,corporate\n10.0.0.0/16,KE,Nairobi,-1.286,36.817,3,residential\n")
        with open(local, "w") as f:
            f.write(head + "# comment line\n172.18.0.0/16,UG,Kampala,0.347,32.582,3,residential\n")
        g = GeoResolver.from_csv(main, local)
        self.assertEqual((g.lookup("172.18.0.1").city, g.lookup("172.18.0.1").category), ("Kampala", "residential"))
        self.assertEqual(g.lookup("10.0.0.9").city, "Nairobi")
        self.assertEqual(GeoResolver.from_csv(main, os.path.join(d, "missing.csv")).lookup("172.18.0.1").city, "Nairobi")
