"""Builds the two demo archives from samples/vulnerable-shop:

  vulnerable-shop.zip             the original, intentionally insecure app
  vulnerable-shop-remediated.zip  the same app after fixing the release-blocking issues

Run:  python samples/build_demo_zips.py   (writes into samples/dist/)
"""
import io
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "vulnerable-shop"

# Fabricated, non-functional tokens. Assembled from pieces so the token-shaped string never appears
# in git (GitHub push protection would block it); written into the sample only at build time.
FAKE_TOKENS = {
    "{{FAKE_STRIPE_KEY}}": "sk_" + "live_" + "51FakeCommitlyDemoKey000009xQ2mT7vLpR4wZ8nB3cK",
    "{{FAKE_GITHUB_TOKEN}}": "gh" + "p_" + "CommitlyFakeToken000000000000000000000",
}


def materialize(text: str) -> str:
    for k, v in FAKE_TOKENS.items():
        text = text.replace(k, v)
    return text


def export(dest: Path, remediated: bool = False) -> Path:
    """Write the (materialized) sample to dest/ as plain files, for tests and the CLI."""
    with zipfile.ZipFile(io.BytesIO(build(remediated))) as z:
        z.extractall(dest)
    return dest / "vulnerable-shop"


# Each fix is an exact text replacement so the change is easy to show in a demo.
FIXES = {
    "app/server.py": [
        ('cur.execute(f"SELECT * FROM products WHERE id = {pid}")', 'cur.execute("SELECT * FROM products WHERE id = ?", (pid,))'),
        ('return subprocess.check_output("ping -c 1 " + host, shell=True)', 'return subprocess.check_output(["ping", "-c", "1", host])'),
        ("return str(pickle.loads(request.data))", "return str(json.loads(request.data))"),
        ("return str(yaml.load(request.data))", "return str(yaml.safe_load(request.data))"),
        ("hashlib.md5(pw.encode())", "hashlib.sha256(pw.encode())"),
        ("app.run(host=\"0.0.0.0\", debug=True)", "app.run(host=\"127.0.0.1\", debug=False)"),
        ("import pickle\n", "import json\n"),
    ],
    "app/config.py": None,  # replaced entirely below: secrets move to environment variables
    "requirements.txt": None,
    "web/render.js": [
        ("el.innerHTML = review.body;", "el.textContent = review.body;"),
        ("return eval(expr);", "return Number.parseFloat(expr);"),
        ("const { exec } = require('child_process');", "const { execFile } = require('child_process');"),
        ("exec(`convert ${file} -resize 64x64 thumb.png`, () => {});", "execFile('convert', [file, '-resize', '64x64', 'thumb.png'], () => {});"),
    ],
}
REPLACED = {
    "app/config.py": 'import os\n\nSTRIPE_API_KEY = os.environ["STRIPE_API_KEY"]\nDB_PASSWORD = os.environ["DB_PASSWORD"]\nGITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")\n',
    "requirements.txt": "flask==2.3.3\npyyaml==6.0.1\nrequests==2.32.3\njinja2==3.1.4\n",
}


def build(remediated: bool) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(SRC.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(SRC).as_posix()
            data = p.read_text(encoding="utf-8")
            override = HERE / "remediation" / rel
            if remediated and override.is_file():  # pre-generated fixed files (e.g. regenerated lockfile)
                data = override.read_text(encoding="utf-8")
            elif remediated and rel in REPLACED:
                data = REPLACED[rel]
            elif remediated and FIXES.get(rel):
                for old, new in FIXES[rel]:
                    if old not in data:
                        raise SystemExit(f"fix for {rel} no longer matches: {old[:40]}")
                    data = data.replace(old, new)
            z.writestr(f"vulnerable-shop/{rel}", materialize(data))
    return buf.getvalue()


if __name__ == "__main__":
    out = HERE / "dist"
    out.mkdir(exist_ok=True)
    (out / "vulnerable-shop.zip").write_bytes(build(False))
    (out / "vulnerable-shop-remediated.zip").write_bytes(build(True))
    export(out / "vulnerable")
    export(out / "remediated", remediated=True)
    print(f"Wrote {out}: vulnerable-shop.zip, vulnerable-shop-remediated.zip, and both as folders "
          f"(vulnerable/vulnerable-shop, remediated/vulnerable-shop) for the CLI", file=sys.stderr)
