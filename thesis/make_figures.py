"""Diagrams and equation images for the thesis (print resolution, black-and-white safe)."""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = Path(__file__).resolve().parent / "figures"
OUT.mkdir(exist_ok=True)
INK, INK2, BLUE, BLUE_BG, GREY_BG = "#0b0b0b", "#52514e", "#2a78d6", "#e8f1fc", "#f3f3f1"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9})


def box(ax, x, y, w, h, title, lines=(), fc="white", ec=INK2, dashed=False, title_size=8.2, lw=1.2):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.12",
                                fc=fc, ec=ec, lw=lw, linestyle="--" if dashed else "-"))
    ax.text(x + 0.15, y + h - 0.18, title, ha="left", va="top", fontsize=title_size, fontweight="bold", color=INK)
    for i, ln in enumerate(lines):
        ax.text(x + 0.15, y + h - 0.5 - i * 0.27, ln, ha="left", va="top", fontsize=7.4, color=INK2)


def arrow(ax, p, q, text=None, style="-|>", dashed=False, off=(0, 0.12), fs=7.8):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle=style, mutation_scale=11, lw=1.1, color=INK2,
                                 linestyle="--" if dashed else "-", shrinkA=2, shrinkB=2))
    if text:
        ax.text((p[0] + q[0]) / 2 + off[0], (p[1] + q[1]) / 2 + off[1], text, ha="center", va="bottom",
                fontsize=fs, color=INK2)


def canvas(w, h):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(0, w * 1.6)
    ax.set_ylim(0, h * 1.6)
    ax.axis("off")
    return fig, ax


def save(fig, name):
    fig.savefig(OUT / name, dpi=250, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def conceptual_framework():
    fig, ax = canvas(6.6, 4.0)
    ax.text(0.1, 6.25, "Independent variable: authentication approach", fontsize=7.6, color=INK2)
    box(ax, 0.1, 2.9, 2.75, 2.6, "Contextual risk signals",
        ["IP address and reputation", "Location, impossible travel", "Device fingerprint", "Time of access",
         "Failed login attempts"])
    ax.add_patch(FancyBboxPatch((3.2, 1.9), 3.3, 4.1, boxstyle="round,pad=0.02,rounding_size=0.12",
                                fc=BLUE_BG, ec=BLUE, lw=1.6))
    ax.text(3.35, 5.85, "Adaptive MFA framework", fontsize=8.4, fontweight="bold", va="top")
    box(ax, 3.4, 3.9, 2.9, 1.5, "Risk engine", ["Weighted risk score 0–100", r"$R = \sum_i w_i \, s_i$"])
    box(ax, 3.4, 2.1, 2.9, 1.5, "Policy decision", ["Low: password only", "Medium: password + OTP", "High: strong MFA or block"])
    arrow(ax, (4.85, 3.9), (4.85, 3.6))
    arrow(ax, (2.7, 4.2), (3.2, 4.2))
    ax.text(7.1, 6.25, "Dependent variables", fontsize=7.6, color=INK2)
    box(ax, 7.0, 4.3, 3.4, 1.7, "Security effectiveness",
        ["Detection rate", "False acceptance rate (FAR)", "False rejection rate (FRR)"])
    box(ax, 7.0, 1.6, 3.4, 2.3, "Usability", ["SUS score", "Login time", "Number of MFA prompts", "Perceived security"])
    arrow(ax, (6.5, 4.6), (7.0, 5.1))
    arrow(ax, (6.5, 3.2), (7.0, 2.9))
    box(ax, 3.2, 0.1, 3.3, 1.35, "Static MFA baseline", ["Second factor at every login,", "regardless of risk"],
        fc=GREY_BG, dashed=True)
    arrow(ax, (6.5, 0.8), (8.7, 1.6), dashed=True)
    ax.text(7.2, 0.45, "compared on the same measures", fontsize=7.2, color=INK2)
    save(fig, "fig2_1_conceptual_framework.png")


def architecture():
    fig, ax = canvas(6.6, 4.2)
    box(ax, 0.1, 4.6, 2.2, 1.3, "User's browser", ["device cookie", "User-Agent"])
    box(ax, 0.1, 2.2, 2.2, 1.4, "Service providers", ["App 1 (OIDC)", "App 2 (SAML/OIDC)"])
    ax.add_patch(FancyBboxPatch((2.9, 0.2), 4.8, 6.1, boxstyle="round,pad=0.02,rounding_size=0.12",
                                fc=BLUE_BG, ec=BLUE, lw=1.6))
    ax.text(3.05, 6.15, "Keycloak identity provider", fontsize=8.4, fontweight="bold", va="top")
    steps = [("1  Username / password form", "verifies the password"),
             ("2  Risk assessment authenticator", "calls risk engine; blocks CRITICAL"),
             ("3  If risk is MEDIUM: OTP form", "one-time code (TOTP)"),
             ("4  If risk is HIGH: strong MFA", "typed code, never a push prompt")]
    for i, (t, sub) in enumerate(steps):
        y = 4.75 - i * 1.15
        box(ax, 3.1, y, 4.4, 0.95, t, [sub])
        if i:
            arrow(ax, (5.3, y + 0.95 + 0.2), (5.3, y + 0.95))
    ax.text(3.2, 0.5, "Event listener: LOGIN / LOGIN_ERROR", fontsize=7.4, color=INK2)
    box(ax, 8.2, 2.7, 2.3, 2.4, "Risk engine", ["5 risk factors", "score R, 0–100", "LOW … CRITICAL", "login history"])
    box(ax, 8.2, 0.3, 2.3, 1.4, "GeoIP and IP", ["reputation table", "(lab: synthetic)"], fc=GREY_BG)
    arrow(ax, (2.3, 5.0), (3.1, 5.0), "login", off=(0, 0.06))
    arrow(ax, (2.3, 2.0), (2.9, 2.0), "token", style="<|-", off=(0, -0.3))
    arrow(ax, (7.5, 4.1), (8.2, 4.1), "/assess", off=(0, -0.32))
    arrow(ax, (6.6, 0.65), (8.5, 2.7), "/event", off=(0.55, -0.2))
    arrow(ax, (9.35, 1.7), (9.35, 2.7))
    save(fig, "fig4_1_architecture.png")


def decision_flow():
    fig, ax = canvas(6.6, 3.0)
    box(ax, 0.1, 2.2, 1.9, 1.2, "Login attempt", ["user, IP, device,", "User-Agent"])
    box(ax, 2.5, 2.2, 1.9, 1.2, "Password", ["correct?"])
    box(ax, 4.9, 2.2, 2.0, 1.2, "Risk score R", ["0–100 points,", "5 risk factors"])
    box(ax, 7.4, 3.65, 3.15, 0.85, "0–29: LOW", ["password only"], fc="white")
    box(ax, 7.4, 2.65, 3.15, 0.85, "30–59: MEDIUM", ["password + OTP (TOTP)"], fc=BLUE_BG, ec=BLUE)
    box(ax, 7.4, 1.65, 3.15, 0.85, "60–84: HIGH", ["strong MFA (typed code)"], fc=BLUE_BG, ec=BLUE)
    box(ax, 7.4, 0.3, 3.15, 1.1, "85–100: CRITICAL", ["blocked; also a HIGH score", "with a sign of attack"], fc=GREY_BG)
    box(ax, 2.5, 0.2, 1.9, 1.1, "Reject", ["record failure"], fc=GREY_BG)
    arrow(ax, (2.0, 2.8), (2.5, 2.8))
    arrow(ax, (4.4, 2.8), (4.9, 2.8), "yes")
    arrow(ax, (3.45, 2.2), (3.45, 1.3), "no", off=(0.25, 0))
    arrow(ax, (6.9, 3.0), (7.4, 4.07))
    arrow(ax, (6.9, 2.85), (7.4, 3.07))
    arrow(ax, (6.9, 2.7), (7.4, 2.07))
    arrow(ax, (6.9, 2.55), (7.4, 0.85))
    save(fig, "fig4_2_decision_flow.png")


EQUATIONS = {
    "eq_risk": r"$R \;=\; \sum_{i=1}^{n} w_i \, s_i, \qquad \sum_{i=1}^{n} w_i = 100,\quad s_i \in [0,1],\quad 0 \leq R \leq 100$",
    "eq_far": r"$\mathrm{FAR} \;=\; \dfrac{\mathrm{attack\ attempts\ accepted}}{\mathrm{total\ attack\ attempts}}$",
    "eq_frr": r"$\mathrm{FRR} \;=\; \dfrac{\mathrm{legitimate\ logins\ challenged\ or\ blocked}}{\mathrm{total\ legitimate\ logins}}$",
    "eq_n": r"$n \;\approx\; \left(\dfrac{z_{1-\alpha/2} + z_{1-\beta}}{d}\right)^{2} \;=\; \left(\dfrac{1.96 + 0.84}{0.5}\right)^{2} \;\approx\; 31.4$",
    "eq_fatigue": r"$P(\mathrm{at\ least\ one\ approval}) \;=\; 1 - (1 - p)^{k}$",
    "eq_sus": r"$\mathrm{SUS} \;=\; 2.5 \times \left[\,\sum_{i\ \mathrm{odd}} (x_i - 1) \;+\; \sum_{i\ \mathrm{even}} (5 - x_i)\right]$",
    "eq_levels": r"$\mathrm{level}(R) = \begin{cases}\mathrm{LOW} & R < T_{low}\\ \mathrm{MEDIUM} & T_{low} \leq R < T_{high}\\ \mathrm{HIGH} & T_{high} \leq R < T_{crit}\\ \mathrm{CRITICAL} & R \geq T_{crit}\end{cases}$",
}


def equations():
    for name, tex in EQUATIONS.items():
        if "cases" in tex:   # mathtext has no cases environment: draw as four lines
            fig = plt.figure(figsize=(5.4, 1.25))
            rows = [r"$\mathrm{LOW}$ (password only)  if  $R < T_{low}$",
                    r"$\mathrm{MEDIUM}$ (password + OTP)  if  $T_{low} \leq R < T_{high}$",
                    r"$\mathrm{HIGH}$ (strong MFA)  if  $T_{high} \leq R < T_{crit}$",
                    r"$\mathrm{CRITICAL}$ (block)  if  $R \geq T_{crit}$ or a sign of attack"]
            fig.text(0.02, 0.5, r"$\mathrm{level}(R) =$", fontsize=13, va="center")
            for i, r in enumerate(rows):
                fig.text(0.26, 0.86 - i * 0.24, r, fontsize=12, va="center")
        else:
            fig = plt.figure(figsize=(6, 0.7))
            fig.text(0.5, 0.5, tex, fontsize=14, ha="center", va="center")
        fig.savefig(OUT / f"{name}.png", dpi=300, bbox_inches="tight", pad_inches=0.04, facecolor="white")
        plt.close(fig)


if __name__ == "__main__":
    conceptual_framework()
    architecture()
    decision_flow()
    equations()
    print("figures written to", OUT)


