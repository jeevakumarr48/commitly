"""Incremental vs full pull-request scans: same gate answer, less work.
For each scenario the CLI runs twice in fresh processes (SF_INCREMENTAL_PR_SCANS=true/false) and the
introduced findings are compared item by item. Needs git for the pygoat scenario. Writes out/incremental.json."""
import importlib.util, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "benchmarks" / "out"; OUT.mkdir(exist_ok=True)
spec = importlib.util.spec_from_file_location("d", ROOT / "samples" / "build_demo_zips.py"); d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
tmp = Path(tempfile.mkdtemp())
PR_FILE = 'import sqlite3\n\ndef pay(db, oid, amt):\n    db.execute(f"UPDATE orders SET paid = {amt} WHERE id = \'{oid}\'")\n'

def variant(src: Path, name: str, extra: dict[str, str]) -> Path:
    dst = tmp / name
    shutil.copytree(src, dst)
    for rel, text in extra.items():
        (dst / rel).parent.mkdir(parents=True, exist_ok=True); (dst / rel).write_text(text)
    return dst

vuln = d.export(tmp / "v")
fixed = d.export(tmp / "f", remediated=True)
scen = [("sample: PR adds one insecure file", vuln, variant(vuln, "vpr", {"app/payments.py": PR_FILE})),
        ("sample: PR applies all fixes (many files)", vuln, fixed)]
if os.environ.get("SKIP_PYGOAT") != "1":
    pg = tmp / "pygoat"
    subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/adeyosemanputra/pygoat", str(pg)], check=True)
    shutil.rmtree(pg / ".git")
    scen.append(("pygoat (OWASP): PR adds one insecure file", pg, variant(pg, "pgpr", {"introduction/payments.py": PR_FILE})))

def run(base, head, inc):
    out = tmp / f"r{time.time_ns()}.json"
    env = {**os.environ, "SF_INCREMENTAL_PR_SCANS": "true" if inc else "false", "SF_TRIVY_OFFLINE": "true"}
    t = time.perf_counter()
    p = subprocess.run([sys.executable, "-m", "app.cli", "scan", str(head), "--baseline", str(base), "--json", str(out)],
                       cwd=ROOT / "backend", env=env, capture_output=True, text=True)
    head_wall = time.perf_counter() - t
    r = json.loads(out.read_text())
    return {"exit": p.returncode, "introduced": r["introduced"], "fixed": r["fixed"], "gate": r["gate"]["result"],
            "items": sorted((x["rule_id"], x["file"], x["line"]) for x in r["introduced_items"]),
            "pr_scan_ms": sum(e["ms"] or 0 for e in r["scanners"] if e["status"] == "succeeded"),
            "skipped": [e["scanner"] for e in r["scanners"] if e["status"] == "skipped"], "wall_s": round(head_wall, 1)}

res = []
for name, base, head in scen:
    full, inc = run(base, head, False), run(base, head, True)
    row = {"scenario": name, "full": {k: v for k, v in full.items() if k != "items"}, "incremental": {k: v for k, v in inc.items() if k != "items"},
           "same_introduced": full["items"] == inc["items"], "same_gate": full["gate"] == inc["gate"]}
    res.append(row); print(json.dumps(row))
json.dump(res, open(OUT / "incremental.json", "w"), indent=1)
