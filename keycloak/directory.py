"""A realistic university directory in Keycloak: groups, roles, user profile fields and people.

Called by setup_realms.py for both realms (safe to run again: existing items are kept and updated).

  UniLab University (groups)                 realm role(s)           admin-console rights
  ├── Students
  │   ├── Undergraduate                      student                 -
  │   └── Postgraduate                       student                 -
  ├── Staff
  │   ├── Academic                           staff, lecturer         -
  │   └── Administrative                     staff                   -
  ├── IT Department
  │   ├── Helpdesk                           staff, it-helpdesk      view / manage users, view groups
  │   └── Security Operations                staff, risk-admin*      view users and events, view groups
  └── Research Study
      └── Participants                       study-participant       -
  * risk-admin (dashboard access) exists in the adaptive realm only.

All people are fictional. They share the lab's test password (LAB_USER_PASSWORD, default in
setup_realms.py) and set up an authenticator app at their first sign-in.
"""
from __future__ import annotations

import urllib.parse

ROLES = {
    "student": "Enrolled student",
    "staff": "University employee",
    "lecturer": "Teaches courses",
    "it-helpdesk": "IT helpdesk: may manage user accounts in the Keycloak admin console",
    "study-participant": "Participant in the MFA usability study",
}

# group path -> (realm roles, realm-management client roles, description)
GROUPS = {
    "Students/Undergraduate": (["student"], [], "Bachelor's degree students"),
    "Students/Postgraduate": (["student"], [], "Master's and PhD students"),
    "Staff/Academic": (["staff", "lecturer"], [], "Lecturers and researchers"),
    "Staff/Administrative": (["staff"], [], "Registry, finance and other administrative offices"),
    "IT Department/Helpdesk": (["staff", "it-helpdesk"], ["view-users", "manage-users", "query-users", "query-groups"],
                               "First-line support: unlock accounts, reset passwords and authenticators"),
    "IT Department/Security Operations": (["staff", "risk-admin"], ["view-users", "query-users", "query-groups", "view-events"],
                                          "Security analysts: risk dashboard, sign-in events"),
    "Research Study/Participants": (["study-participant"], [], "Accounts p01-p45 for the usability study"),
}

PROFILE_GROUP = {"name": "university", "displayHeader": "University details",
                 "displayDescription": "Information from the student and staff records"}
PROFILE_FIELDS = [
    ("memberNumber", "Student / staff number"),
    ("department", "Department"),
    ("faculty", "Faculty"),
    ("position", "Position / programme"),
    ("phone", "Phone"),
]

# username, first, last, group, member number, department, faculty, position, enabled
PEOPLE = [
    ("amina.wanjiru", "Amina", "Wanjiru", "Students/Undergraduate", "S2023/0451", "Computer Science", "Science and Technology", "BSc Computer Science, year 3", True),
    ("brian.otieno", "Brian", "Otieno", "Students/Undergraduate", "S2022/1187", "Information Technology", "Science and Technology", "BSc Information Technology, year 4", True),
    ("faith.chebet", "Faith", "Chebet", "Students/Undergraduate", "S2024/0093", "Business Administration", "Business", "BCom Finance, year 2", True),
    ("kevin.mwangi", "Kevin", "Mwangi", "Students/Undergraduate", "S2023/0760", "Electrical Engineering", "Engineering", "BSc Electrical Engineering, year 3", True),
    ("grace.akinyi", "Grace", "Akinyi", "Students/Undergraduate", "S2025/0014", "Nursing", "Health Sciences", "BSc Nursing, year 1", True),
    ("george.omondi", "George", "Omondi", "Students/Undergraduate", "S2020/0332", "Economics", "Business", "Graduated 2025 - account disabled", False),
    ("mercy.njeri", "Mercy", "Njeri", "Students/Postgraduate", "P2024/0012", "Computer Science", "Science and Technology", "MSc Cyber Security", True),
    ("samuel.ouma", "Samuel", "Ouma", "Students/Postgraduate", "P2023/0005", "Information Systems", "Science and Technology", "PhD Information Systems", True),
    ("joseph.kamau", "Joseph", "Kamau", "Staff/Academic", "EMP-1043", "Computer Science", "Science and Technology", "Senior Lecturer", True),
    ("lucy.wambui", "Lucy", "Wambui", "Staff/Academic", "EMP-1177", "Information Systems", "Science and Technology", "Lecturer", True),
    ("peter.ndungu", "Peter", "Ndungu", "Staff/Administrative", "EMP-0688", "Registrar's Office", "Administration", "Senior Registry Officer", True),
    ("esther.atieno", "Esther", "Atieno", "Staff/Administrative", "EMP-0912", "Finance Office", "Administration", "Accountant", True),
    ("tom.kibet", "Tom", "Kibet", "IT Department/Helpdesk", "EMP-1302", "ICT Services", "Administration", "Helpdesk Technician", True),
    ("ruth.nyambura", "Ruth", "Nyambura", "IT Department/Security Operations", "EMP-1256", "ICT Services", "Administration", "Information Security Analyst", True),
]


def _ensure_profile(adm, realm):
    """Declare the extra fields, so Keycloak (user profile) keeps and shows them."""
    prof = adm.call("GET", f"/realms/{realm}/users/profile")
    names = {a["name"] for a in prof.get("attributes", [])}
    changed = False
    if not any(g.get("name") == PROFILE_GROUP["name"] for g in prof.get("groups", [])):
        prof.setdefault("groups", []).append(PROFILE_GROUP)
        changed = True
    for name, label in PROFILE_FIELDS:
        if name not in names:
            prof["attributes"].append({"name": name, "displayName": label, "group": "university",
                                       "permissions": {"view": ["admin", "user"], "edit": ["admin"]},
                                       "multivalued": False})
            changed = True
    if changed:
        adm.call("PUT", f"/realms/{realm}/users/profile", prof)


def _group_id(adm, realm, path):
    """Id of the group at `path` (e.g. "Students/Undergraduate"), creating it and its parents if needed."""
    parent = None
    for depth, name in enumerate(path.split("/"), start=1):
        sub = "/".join(path.split("/")[:depth])
        try:
            g = adm.call("GET", f"/realms/{realm}/group-by-path/{urllib.parse.quote(sub)}")
        except RuntimeError:
            g = None
        if not g:
            if parent is None:
                adm.call("POST", f"/realms/{realm}/groups", {"name": name})
            else:
                adm.call("POST", f"/realms/{realm}/groups/{parent}/children", {"name": name})
            g = adm.call("GET", f"/realms/{realm}/group-by-path/{urllib.parse.quote(sub)}")
        parent = g["id"]
    return parent


def _user_id(adm, realm, username):
    found = adm.call("GET", f"/realms/{realm}/users?" + urllib.parse.urlencode({"username": username, "exact": "true"}))
    return found[0]["id"] if found else None


def setup_directory(adm, realm, password, participants=45, admin_user=None):
    _ensure_profile(adm, realm)
    for name, desc in ROLES.items():
        adm.call("POST", f"/realms/{realm}/roles", {"name": name, "description": desc})
    rm = adm.call("GET", f"/realms/{realm}/clients?clientId=realm-management")[0]["id"]
    gids = {}
    for path, (roles, client_roles, desc) in GROUPS.items():
        gid = gids[path] = _group_id(adm, realm, path)
        g = adm.call("GET", f"/realms/{realm}/groups/{gid}")
        adm.call("PUT", f"/realms/{realm}/groups/{gid}", {**g, "attributes": {**g.get("attributes", {}), "description": [desc]}})
        reps = []
        for r in roles:
            try:
                reps.append(adm.call("GET", f"/realms/{realm}/roles/{r}"))
            except RuntimeError:   # risk-admin exists in the adaptive realm only
                pass
        if reps:
            adm.call("POST", f"/realms/{realm}/groups/{gid}/role-mappings/realm", reps)
        if client_roles:
            reps = [adm.call("GET", f"/realms/{realm}/clients/{rm}/roles/{r}") for r in client_roles]
            adm.call("POST", f"/realms/{realm}/groups/{gid}/role-mappings/clients/{rm}", reps)

    for (user, first, last, path, number, dept, faculty, position, enabled) in PEOPLE:
        domain = "students.unilab.test" if path.startswith("Students") else "unilab.test"
        attrs = {"memberNumber": [number], "department": [dept], "faculty": [faculty], "position": [position]}
        uid = _user_id(adm, realm, user)
        if uid is None:
            adm.call("POST", f"/realms/{realm}/users", {
                "username": user, "enabled": enabled, "emailVerified": True, "firstName": first, "lastName": last,
                "email": f"{user}@{domain}", "attributes": attrs, "requiredActions": ["CONFIGURE_TOTP"],
                "credentials": [{"type": "password", "value": password, "temporary": False}]})
            uid = _user_id(adm, realm, user)
        else:   # keep the password and factors, refresh the record
            u = adm.call("GET", f"/realms/{realm}/users/{uid}")
            adm.call("PUT", f"/realms/{realm}/users/{uid}", {**u, "firstName": first, "lastName": last,
                     "enabled": enabled, "attributes": {**u.get("attributes", {}), **attrs}})
        adm.call("PUT", f"/realms/{realm}/users/{uid}/groups/{gids[path]}")

    for i in range(1, participants + 1):   # the study accounts created by setup_realms.py
        uid = _user_id(adm, realm, f"p{i:02d}")
        if uid:
            adm.call("PUT", f"/realms/{realm}/users/{uid}/groups/{gids['Research Study/Participants']}")
    if admin_user:
        uid = _user_id(adm, realm, admin_user)
        if uid:
            u = adm.call("GET", f"/realms/{realm}/users/{uid}")
            adm.call("PUT", f"/realms/{realm}/users/{uid}", {**u, "attributes": {**u.get("attributes", {}),
                     "memberNumber": ["EMP-0001"], "department": ["ICT Services"], "faculty": ["Administration"],
                     "position": ["Security Administrator (dashboard)"]}})
            adm.call("PUT", f"/realms/{realm}/users/{uid}/groups/{gids['IT Department/Security Operations']}")
    return len(PEOPLE)
