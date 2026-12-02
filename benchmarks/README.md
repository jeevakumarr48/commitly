# Benchmarks

Reproduces the numbers in the paper's results section. Needs the five scanners on `PATH`.

```bash
cd backend && source .venv/bin/activate
python ../benchmarks/run_bench.py            # vulnerable-shop: scan, unchanged rescan, fixed rescan, analysis, patches
python ../benchmarks/run_github.py master master   # Vulnerable-Flask-App and pygoat via the GitHub clone path
pip install matplotlib && python ../benchmarks/figures.py
```

Output goes to `benchmarks/out/` (JSON and PNG). Each script uses a throwaway database.
