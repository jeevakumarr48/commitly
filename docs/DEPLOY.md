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

## Free hosting: Hugging Face Spaces (recommended)

A full five-scanner scan peaks at about **2.1 GB** of memory (measured: API, dashboard and scanners together). That rules out 512 MB free tiers such as Render Free. A Hugging Face **Docker Space** on the free CPU tier has 2 vCPU and 16 GB.

**One-time setup** (about 5 minutes):
1. Create a free account at huggingface.co.
2. Create an access token with **write** permission: Settings → Access Tokens.
3. In this GitHub repository, open **Settings → Secrets and variables → Actions**:
   - New repository **secret** `HF_TOKEN`, set to the token.
   - New repository **variable** `HF_SPACE`, set to `<your-hf-username>/commitly`.
4. Open **Actions → Deploy public demo → Run workflow**.

The workflow creates the Space if needed and uploads the build context. The Space then builds the image itself; the first build takes about 10 minutes. The demo is live at `https://<your-hf-username>-commitly.hf.space`. After that, every push to `main` redeploys.

**Notes**
- Free Spaces sleep after a period without visitors. The first visit after that takes a minute or two to wake.
- Storage is temporary, so each restart starts fresh with the sample loaded again.

## Any other Docker host

Fly.io, Railway, Koyeb, a VM and similar hosts all work. Run the image with at least 2 GB of memory, expose `$PORT`, and set `SF_PUBLIC_DEMO=true` for a public instance. For a private team instance, set `SF_API_KEYS` instead (see the README), and mount `/data` on a persistent volume.
