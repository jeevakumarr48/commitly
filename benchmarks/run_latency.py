"""Real-time latency: time from an event being published on the server to a client receiving it over SSE.
Needs a running backend (default http://localhost:8000). Starts one sample scan and listens to its events.
Writes benchmarks/out/latency.json."""
import json, os, statistics, threading, time, urllib.request
from pathlib import Path
API = os.environ.get("COMMITLY_API", "http://localhost:8000")
HDR = {"Authorization": f"Bearer {os.environ['COMMITLY_KEY']}"} if os.environ.get("COMMITLY_KEY") else {}
OUT = Path(__file__).resolve().parent / "out"; OUT.mkdir(exist_ok=True)
got, done = [], threading.Event()

def listen():
    req = urllib.request.Request(API + "/api/events", headers={"Accept": "text/event-stream", **HDR})
    with urllib.request.urlopen(req, timeout=120) as r:
        for raw in r:
            line = raw.decode().strip()
            if line.startswith("data: "):
                ev = json.loads(line[6:])
                got.append((ev["type"], (time.time() - ev["ts"]) * 1000))
                if ev["type"] == "scan.finished":
                    done.set(); return

t = threading.Thread(target=listen, daemon=True); t.start(); time.sleep(0.5)
repos = json.loads(urllib.request.urlopen(urllib.request.Request(API + "/api/repositories", headers=HDR)).read())["items"]
demo = next((r for r in repos if r["is_demo"]), None)
url = f"/api/repositories/{demo['id']}/scan" if demo else "/api/demo/sample-repository"
urllib.request.urlopen(urllib.request.Request(API + url, method="POST", data=b'{"force": true}' if demo else b"",
                                              headers={"Content-Type": "application/json", **HDR}))
done.wait(120)
lat = [ms for _, ms in got]
res = {"events": len(got), "median_ms": round(statistics.median(lat), 1), "max_ms": round(max(lat), 1), "by_type": got}
json.dump(res, open(OUT / "latency.json", "w"), indent=1)
print({k: v for k, v in res.items() if k != "by_type"})
