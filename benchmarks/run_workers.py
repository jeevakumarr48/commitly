"""Scale-out with separate worker processes (SF_WORKER_MODE=external).

Starts a real API server, uploads N distinct copies of the sample, and lets K independent
`python -m app.worker` processes drain the database queue. Measures throughput, API latency during the
load, and that every scan.finished event reached a live SSE client through the cross-process relay.
Each K uses a fresh database. Writes out/workers.json."""
import io, json, os, signal, statistics, subprocess, sys, tempfile, threading, time, zipfile, importlib.util
from pathlib import Path
import httpx
ROOT = Path(__file__).resolve().parents[1]; BE = ROOT / "backend"
OUT = ROOT / "benchmarks" / "out"; OUT.mkdir(exist_ok=True)
N = int(os.environ.get("WORKERS_N", "12"))
spec = importlib.util.spec_from_file_location("d", ROOT / "samples" / "build_demo_zips.py"); d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
base_zip = d.build(False)

def variant(i):
    zin = zipfile.ZipFile(io.BytesIO(base_zip)); buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in zin.namelist(): z.writestr(n, zin.read(n))
        z.writestr("vulnerable-shop/VARIANT.txt", f"variant {i}\n")
    return buf.getvalue()

def run(k: int, port: int):
    tmp = tempfile.mkdtemp()
    env = {**os.environ, "SF_DATABASE_URL": f"sqlite:///{tmp}/w.db", "SF_DATA_DIR": f"{tmp}/data", "SF_WORKER_MODE": "external",
           "SF_TRIVY_OFFLINE": "true", "SF_MAX_CONCURRENT_SCANS": "1"}
    api = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port)], cwd=BE, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    B = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(B + "/api/health").status_code == 200: break
        except httpx.HTTPError: time.sleep(0.2)
    finished, stop = [], threading.Event()
    def listen():
        with httpx.stream("GET", B + "/api/events", timeout=None) as r:
            for line in r.iter_lines():
                if line.startswith("event: scan.finished"): finished.append(time.perf_counter())
                if stop.is_set(): break
    threading.Thread(target=listen, daemon=True).start(); time.sleep(0.5)
    ids = [httpx.post(B + "/api/repositories/upload", data={"name": f"w-{i}"}, files={"file": ("s.zip", variant(i), "application/zip")}, timeout=60).json()["id"]
           for i in range(N)]
    t0 = time.perf_counter()
    workers = [subprocess.Popen([sys.executable, "-m", "app.worker", "--concurrency", "1", "--poll", "0.2"], cwd=BE, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(k)]
    lat = []
    while True:
        t = time.perf_counter(); httpx.get(B + "/api/dashboard/overview"); lat.append((time.perf_counter() - t) * 1000)
        st = [httpx.get(B + f"/api/scans?repository_id={r}").json()["items"][0]["status"] for r in ids]
        if all(s not in ("queued", "running") for s in st): break
        time.sleep(0.3)
    total = time.perf_counter() - t0
    time.sleep(1.0)
    stop.set()
    for w in workers: w.send_signal(signal.SIGTERM)
    for w in workers:
        try: w.wait(timeout=10)
        except subprocess.TimeoutExpired: w.kill()
    api.terminate()
    try: api.wait(timeout=5)
    except subprocess.TimeoutExpired: api.kill()  # an open SSE stream delays graceful shutdown
    lat.sort()
    return {"worker_processes": k, "scans": N, "total_s": round(total, 1), "scans_per_min": round(N / total * 60, 1),
            "statuses": {s: st.count(s) for s in set(st)}, "live_scan_finished_events": len(finished),
            "api_p50_ms": round(statistics.median(lat), 1), "api_p95_ms": round(lat[max(0, int(len(lat) * 0.95) - 1)], 1)}

res = []
for i, k in enumerate(int(x) for x in os.environ.get("WORKER_COUNTS", "1,2,4").split(",")):
    res.append(run(k, 8700 + i)); print(json.dumps(res[-1]))
json.dump({"cpu_count": os.cpu_count(), "runs": res}, open(OUT / "workers.json", "w"), indent=1)
