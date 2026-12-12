# Benchmarks

Reproduces the numbers in the paper's results section. Needs the five scanners on `PATH`.

```bash
cd backend && source .venv/bin/activate
python ../benchmarks/run_bench.py            # vulnerable-shop: scan, unchanged rescan, fixed rescan, analysis, patches
python ../benchmarks/run_github.py master master   # Vulnerable-Flask-App and pygoat via the GitHub clone path
pip install matplotlib && python ../benchmarks/figures.py
```

Output goes to `benchmarks/out/` (JSON and PNG). Each script uses a throwaway database.

Round 2:
```bash
SF_TRIVY_OFFLINE=true python ../benchmarks/run_scale.py      # 1, 2 and 4 workers (SCALE_N=12 for 12 scans)
python ../benchmarks/run_latency.py                          # needs a running backend; COMMITLY_KEY=<key> if SF_API_KEYS is set
```
