"""Put a real "Was this you?" e-mail in the lab's test inbox, for a demonstration.

Through the running Keycloak lab, a fresh demo student (alert.demo) signs in three times from a laptop
at home, then once from a new phone. The risk engine e-mails the student; open https://mail.unilab.test,
open the e-mail, click the link and answer "No, it wasn't me" - the phone is blocked and the dashboard
shows a red notification.

Run with the lab started:   .\\lab.ps1 demo-alert     (or: python -m simulation.demo_alert)
"""
from __future__ import annotations

import json
import secrets
import time
import urllib.request

from simulation.live_attack import REALM, UA_VICTIM, Admin, Browser, load_env, sign_in

USER = "alert.demo"
PHONE_UA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36"


def main():
    env = load_env()
    adm = Admin("http://127.0.0.1:8080", env["KC_ADMIN_PASSWORD"])
    for f in adm.call("GET", f"/admin/realms/{REALM}/users?username={USER}&exact=true") or []:
        adm.call("DELETE", f"/admin/realms/{REALM}/users/{f['id']}")       # start fresh every time
    password = "Demo-" + secrets.token_urlsafe(12)                          # only this script knows it
    adm.call("POST", f"/admin/realms/{REALM}/users", {
        "username": USER, "enabled": True, "emailVerified": True, "firstName": "Demo", "lastName": "Student",
        "email": f"{USER}@students.unilab.test", "requiredActions": ["CONFIGURE_TOTP"],
        "attributes": {"memberNumber": ["S2025/9999"], "department": ["Computer Science"],
                       "faculty": ["Science and Technology"], "position": ["Demonstration account"]},
        "credentials": [{"type": "password", "value": password, "temporary": False}]})
    uid = adm.call("GET", f"/admin/realms/{REALM}/users?username={USER}&exact=true")[0]["id"]
    try:
        g = adm.call("GET", f"/admin/realms/{REALM}/group-by-path/Students/Undergraduate")
        adm.call("PUT", f"/admin/realms/{REALM}/users/{uid}/groups/{g['id']}")
    except Exception:
        pass

    home = f"10.0.{secrets.randbelow(200) + 20}.20"                         # a Nairobi home network
    laptop = Browser("http://127.0.0.1:8080", UA_VICTIM, home)
    enrol = {}
    print(f"1/2  {USER} signs in 3 times from a laptop at home ({home}) ...")
    for n in range(3):
        r = sign_in(laptop, USER, password, enrol.get("phone"), enrol if n == 0 else None)
        if r["outcome"] != "granted":
            raise SystemExit(f"sign-in {n + 1} failed: {r}")
    print("2/2  ... then from a phone it has never used (same home Wi-Fi)")
    r = sign_in(Browser("http://127.0.0.1:8080", PHONE_UA, home.rsplit(".", 1)[0] + ".21"), USER, password, enrol["phone"])
    print(f"     result: {r['outcome']} ({r['asked']})")

    for _ in range(20):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:8025/api/v1/search?query=to:{USER}") as resp:
                if json.load(resp)["messages_count"]:
                    print("\nThe e-mail is in the inbox: open https://mail.unilab.test")
                    print('Open "New sign-in to your University Portal account", click the link, then "No, it wasn\'t me".')
                    print("Keep https://dashboard.unilab.test open next to it to see the red notification.")
                    return
        except OSError:
            pass
        time.sleep(0.5)
    print("\nNo e-mail arrived. Check that the lab is running (.\\lab.ps1 status).")


if __name__ == "__main__":
    main()
