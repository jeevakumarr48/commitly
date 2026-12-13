# Deploying a public demo

The repository-root `Dockerfile` builds one image that holds:
- the dashboard;
- the API;
- all five scanners, at pinned versions checked against their SHA-256.

It also includes an offline Trivy vulnerability database. A single port serves everything (`$PORT`, default 7860). The API answers `/api/*` and relays every other `GET` to the internal Next.js server, so live updates and the dashboard share one origin.

```bash
docker build -t commitly .
docker run -p 7860:7860 -e SF_PUBLIC_DEMO=true commitly      # http://localhost:7860
```

## Public demo mode (`SF_PUBLIC_DEMO=true`)

**What visitors can do**
- See real results immediately: the labeled sample app is loaded and scanned on first start.
- Use every sample flow: scans, the sample pull request, auto-fix preview / patch / verify, the analyst, compliance, trends and exports.

**What is refused**, with a clear message:
- registering outside repositories;
- uploading archives;
- deleting anything;
- changing policies;
- container scans;
- opening GitHub pull requests.

Do **not** set `SF_ANTHROPIC_API_KEY` on a public demo, because strangers would spend your credits. The offline rule-based analyst answers instead.

## Free hosting: Render (the live demo)

The live demo, https://commitly-k4z4.onrender.com, runs on Render's free plan (512 MB, sleeps when idle).
A full five-scanner scan peaks at about **2.1 GB**, which does not fit. So `deploy/render/Dockerfile` runs the real scanners on the
labeled sample and its sample pull request **while the image is built** (`python -m app.demo_seed`), bakes the results in, and
sets `SF_DEMO_LIVE_SCANS=false`. Every page works, while scan buttons explain that scans are off on this host. CI builds this image
and runs it under a 512 MB limit; it idles at about 110 MB.

**Setup:** Render → New → Blueprint → public repository URL of this repo → Deploy. `render.yaml` selects the free plan.

**Staying awake.** `.github/workflows/keepalive.yml` requests `/api/health` every 10 minutes so the demo does not sleep. GitHub
pauses scheduled workflows in a public repository after **60 days without commits**; after that the demo sleeps when idle and the
first visit takes about a minute to wake it. Re-enable the workflow in the Actions tab, or push any commit, to restart it.
`render.yaml` sets `autoDeploy: false`, so a new commit reaches the demo only after Manual Deploy → Deploy latest commit.

## Hugging Face Spaces (needs a paid plan for Docker)

Hugging Face now requires a paid plan for Docker Spaces. With one, a Space gets enough memory for live scans. Two ways:
- `deploy/hf-space/Dockerfile`: a single file that builds from this public repo at a pinned commit. Create a Docker Space and add it; no tokens needed.
- `.github/workflows/deploy-demo.yml`: set the `HF_TOKEN` secret and `HF_SPACE` variable, then run **Deploy public demo**.

Free Spaces sleep after a period without visitors, and storage is temporary, so each restart starts fresh with the sample loaded again.

## Any other Docker host

Fly.io, Railway, Koyeb, a VM and similar hosts all work. Run the image with at least 2 GB of memory, expose `$PORT`, and set `SF_PUBLIC_DEMO=true` for a public instance. For a private team instance, set `SF_API_KEYS` instead (see the README), and mount `/data` on a persistent volume.
