import json, matplotlib
from pathlib import Path as _P
ROOT = _P(__file__).resolve().parents[1]
OUTD = ROOT / "benchmarks" / "out"
OUTD.mkdir(exist_ok=True)
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
OUT = str(OUTD) + "/"
S = ["#257de0", "#f47230", "#00b894", "#f2a600"]; INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.titlesize": 12, "axes.titleweight": "bold", "axes.titlecolor": INK, "savefig.dpi": 200})
b = json.load(open(OUTD / "vulnerable_shop.json")); g = json.load(open(OUTD / "public_repos.json"))
import collections
shop = collections.Counter(f["category"] for f in b["scan1_findings"])
repos = {"vulnerable-shop\n(sample)": shop, "Vulnerable-Flask-App": g["Vulnerable-Flask-App"]["by_category"], "pygoat": g["pygoat"]["by_category"]}
cats = [("dependency", "Dependency (Trivy)"), ("sast", "Code / SAST (Semgrep)"), ("secret", "Secrets (Gitleaks, Semgrep)"), ("iac", "IaC (Checkov)")]

def style(ax):
    ax.grid(axis="x", color=GRID, linewidth=0.8); ax.set_axisbelow(True); ax.tick_params(length=0)

# Fig 1: findings per repo by category (horizontal stacked bars)
fig, ax = plt.subplots(figsize=(8, 3.8)); names = list(repos)[::-1]
left = [0] * 3
for i, (k, lab) in enumerate(cats):
    vals = [repos[n].get(k, 0) for n in names]
    ax.barh(names, vals, left=left, color=S[i], edgecolor="white", linewidth=2, height=0.55, label=lab)
    left = [l + v for l, v in zip(left, vals)]
for y, t in enumerate(left): ax.text(t + 8, y, f"{t}", va="center", color=INK, fontweight="bold")
style(ax); ax.set_xlabel("Unique findings after normalization and correlation"); ax.set_xlim(0, max(left) * 1.1)
ax.set_title("Findings per repository, by category", loc="left")
ax.legend(ncol=2, frameon=False, loc="upper center", bbox_to_anchor=(0.45, -0.22), fontsize=9, labelcolor=INK2)
fig.tight_layout(); fig.savefig(OUT + "fig1_findings_by_category.png"); plt.close(fig)

# Fig 2: per-scanner time, per repo (grouped)
scn = ["semgrep", "gitleaks", "trivy", "checkov", "syft"]
times = {"vulnerable-shop": {e["scanner"]: e["duration_ms"] for e in b["scan1_exec"]}}
for n in ("Vulnerable-Flask-App", "pygoat"): times[n] = {e["scanner"]: e["duration_ms"] for e in g[n]["executions"]}
fig, ax = plt.subplots(figsize=(8, 3.6)); w = 0.26
for i, (n, t) in enumerate(times.items()):
    xs = [j + (i - 1) * w for j in range(len(scn))]; vs = [t[s] / 1000 for s in scn]
    ax.bar(xs, vs, width=w - 0.03, color=S[i], label=n)
    for x, v in zip(xs, vs): ax.text(x, v + 0.07, (f"{v:.1f}" if v >= 0.05 else "<0.1"), ha="center", fontsize=8, color=INK2)
ax.set_xticks(range(len(scn)), ["Semgrep", "Gitleaks", "Trivy*", "Checkov", "Syft"]); ax.grid(axis="y", color=GRID); ax.set_axisbelow(True); ax.tick_params(length=0)
ax.set_ylabel("Seconds"); ax.set_title("Scanner run time per repository", loc="left")
ax.legend(frameon=False, fontsize=9, labelcolor=INK2)
fig.text(0.01, 0.01, "*Trivy with a pre-cached vulnerability DB (--skip-download). One run each, Linux container.", fontsize=8, color=INK2)
fig.tight_layout(rect=(0, 0.04, 1, 1)); fig.savefig(OUT + "fig2_scanner_time.png"); plt.close(fig)

# Fig 3: before vs after remediation, open findings by severity
sev = ["critical", "high", "medium", "low"]
before = collections.Counter(f["severity"] for f in b["scan1_findings"])
# after: open findings after fixed rescan = unique_findings in fixed scan; severity from findings list not stored → count from json if present
after = b.get("fixed_by_severity") or {}
fig, ax = plt.subplots(figsize=(6.5, 4.0)); w = 0.36
xs = range(len(sev))
ax.bar([x - w/2 for x in xs], [before.get(s, 0) for s in sev], w - 0.03, color=S[0], label=f"Before fixes (release BLOCKED, readiness {b['eval1']['readiness_score']:.0f})")
ax.bar([x + w/2 for x in xs], [after.get(s, 0) for s in sev], w - 0.03, color=S[1], label=f"After fixes (release WARNINGS, readiness {b['eval_fixed']['readiness_score']:.0f})")
for x, s in zip(xs, sev):
    ax.text(x - w/2, before.get(s, 0) + 0.4, before.get(s, 0), ha="center", fontsize=9, color=INK)
    ax.text(x + w/2, after.get(s, 0) + 0.4, after.get(s, 0), ha="center", fontsize=9, color=INK)
ax.set_xticks(list(xs), [s.capitalize() for s in sev]); ax.grid(axis="y", color=GRID); ax.set_axisbelow(True); ax.tick_params(length=0)
ax.set_ylabel("Open findings"); ax.set_title("vulnerable-shop: open findings before and after fixes", loc="left")
ax.legend(frameon=False, fontsize=8.5, labelcolor=INK2, loc="upper center", bbox_to_anchor=(0.5, -0.1), ncol=1)
fig.tight_layout(); fig.savefig(OUT + "fig3_before_after.png"); plt.close(fig)
print(before, after)
