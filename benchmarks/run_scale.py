"""Scalability: queue N scans at once and measure throughput and API responsiveness for 1, 2 and 4 workers.
Each worker count runs in a fresh process with a fresh database. Writes benchmarks/out/scale.json."""
import json, os, statistics, subprocess, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
OUTD = ROOT / "benchmarks" / "out"; OUTD.mkdir(exist_ok=True)
N = int(os.environ.get("SCALE_N", "8"))

CHILD = r'''
import io, json, os, statistics, sys, tempfile, threading, time, zipfile, importlib.util
tmp = tempfile.mkdtemp()
os.environ.update(SF_DATABASE_URL=f"sqlite:///{tmp}/s.db", SF_DATA_DIR=f"{tmp}/data", SF_MAX_CONCURRENT_SCANS=sys.argv[1])
sys.path.insert(0, sys.argv[3])
spec = importlib.util.spec_from_file_location("d", sys.argv[4]); d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
from fastapi.testclient import TestClient
from app.main import app
N = int(sys.argv[2])
def variant(i):  # distinct content per repo so the unchanged-source cache never kicks in
    zin = zipfile.ZipFile(io.BytesIO(d.build(False))); buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in zin.namelist(): z.writestr(n, zin.read(n))
        z.writestr("vulnerable-shop/VARIANT.txt", f"variant {i}\n")
    return buf.getvalue()
zips = [variant(i) for i in range(N)]
with TestClient(app) as c:
    lat, stop = [], threading.Event()
    def probe():
        while not stop.is_set():
            t = time.perf_counter(); c.get("/api/dashboard/overview"); lat.append((time.perf_counter() - t) * 1000); time.sleep(0.2)
    t0 = time.perf_counter()
    ids = [c.post("/api/repositories/upload", data={"name": f"scale-{i}"}, files={"file": ("s.zip", z, "application/zip")}).json()["id"] for i, z in enumerate(zips)]
    submit = time.perf_counter() - t0
    th = threading.Thread(target=probe); th.start()
    while True:
        st = [c.get(f"/api/scans?repository_id={r}").json()["items"][0]["status"] for r in ids]
        if all(s not in ("queued", "running") for s in st): break
        time.sleep(0.5)
    total = time.perf_counter() - t0
    stop.set(); th.join()
    errs = []
    for r in ids:
        sc = c.get(f"/api/scans?repository_id={r}").json()["items"][0]
        if sc["status"] != "completed":
            det = c.get(f"/api/scans/{sc['id']}").json()
            errs.append({"error": sc["error"], "exec": [(e["scanner"], e["status"], (e.get("error") or "")[:300]) for e in det["executions"] if e["status"] != "succeeded"]})
    lat.sort()
    print(json.dumps({"workers": int(sys.argv[1]), "scans": N, "submit_s": round(submit, 2), "total_s": round(total, 1),
                      "scans_per_min": round(N / total * 60, 1), "statuses": {s: st.count(s) for s in set(st)},
                      "api_p50_ms": round(statistics.median(lat), 1), "api_p95_ms": round(lat[int(len(lat) * 0.95) - 1], 1), "api_samples": len(lat), "errors": errs}))
'''
res = []
for w in [int(x) for x in os.environ.get('SCALE_WORKERS', '1,2,4').split(',')]:
    out = subprocess.run([sys.executable, "-c", CHILD, str(w), str(N), str(ROOT / "backend"), str(ROOT / "samples" / "build_demo_zips.py")],
                         capture_output=True, text=True, cwd=ROOT / "backend")
    if os.environ.get('SCALE_DEBUG'): open('/tmp/scale_err.txt', 'a').write(out.stderr)
    line = [l for l in out.stdout.splitlines() if l.startswith("{")]
    if not line:
        print(out.stderr[-2000:]); sys.exit(1)
    res.append(json.loads(line[-1])); print(res[-1])
json.dump({"cpu_count": os.cpu_count(), "runs": res}, open(OUTD / "scale.json", "w"), indent=1)
