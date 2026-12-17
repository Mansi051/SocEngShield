# Social Engineering Attack Detection System

A production-style split-architecture application that detects social engineering attacks (phishing, Business Email Compromise, credential harvesting, OTP theft, reward scams, and pretexting) by combining semantic Retrieval-Augmented Generation (`all-MiniLM-L6-v2` via ONNX Runtime / `fastembed` over 2,072 attack patterns) with a multi-signal heuristic rule engine and bidirectional signal fusion.

> **Live Demo & Screenshots**
> - **Frontend Demo (Vercel):** `https://<your-vercel-app>.vercel.app` *(placeholder — replace after deploying)*
> - **Backend API Health (Render Free Tier):** `https://<your-render-service>.onrender.com/health` *(placeholder — replace after deploying)*
> - **Screenshots:** *(Add screenshots of the SocEngShield workbench, risk gauge, signal breakdown, and matched RAG patterns in `docs/screenshots/` and link them here.)*

---

## Architecture Overview

```text
+----------------------------------+         HTTPS (JSON)         +-----------------------------------------+
|        Next.js Frontend          |  ------------------------->  |            FastAPI Backend              |
|  TypeScript + Tailwind (Vercel)  |    POST /analyze             |   Uvicorn + Python 3.11 (Render Docker) |
|                                  |    GET  /health              |                                         |
|  - Payload Inspector & Presets   |  <-------------------------  |  Docker Build-Time Precomputation:      |
|  - Session Triage Log (in-mem)   |    Verdict, scores, signals  |   - ONNX all-MiniLM-L6-v2 cached (86.9MB)|
|  - Cold-start status indicator   |                              |   - 2,072 pattern vectors (.npz, 3.04MB)  |
|  - Threat Gauge & Playbook tabs  |                              |                                         |
+----------------------------------+                              |  Startup Lifespan (~213 MB RSS):        |
                                                                  |   - Loads model + .npz once at boot     |
                                                                  |                                         |
                                                                  |  Per-Request Pipeline:                  |
                                                                  |   1. Obfuscation & multilingual norm.   |
                                                                  |   2. Cosine-similarity RAG (60%)        |
                                                                  |   3. 5-signal Rule Engine + URLs (40%)  |
                                                                  |   4. Bidirectional fusion & explanation |
                                                                  +-----------------------------------------+
```

### Why the Architecture Is Split (Vercel + Render Free Tier Docker)

Originally this project was a monolithic Streamlit app (`dashboard/app.py`). Splitting it into a **Next.js frontend on Vercel** and a **FastAPI Docker backend on Render Free Tier** fits free hosting limits cleanly:

1. **Vercel bundle limits:** Vercel Serverless Functions have a 250 MB unzipped bundle limit. Even after replacing PyTorch (`986.9 MB`) with `fastembed` + ONNX Runtime (`219.9 MB` `site-packages`, including `pytest`/`pip`), adding the `86.9 MB` ONNX model weights and `3.04 MB` pattern embeddings puts the full backend at `~310 MB`—above Vercel's 250 MB limit.
2. **Long-lived container vs. cold serverless invocations:** In a Render Docker container, the `all-MiniLM-L6-v2` ONNX weights and precomputed 2,072-pattern `.npz` embeddings are baked into the image at build time and loaded **once** during FastAPI `lifespan` startup (`~212.9 MB` RSS at startup, `~224.0 MB` RSS after 20 varied requests—well within Render's 512 MB free tier).

> **Fallback Demo:** The original Streamlit dashboard (`dashboard/app.py`) is preserved untouched so you can still run `streamlit run dashboard/app.py` locally or on Streamlit Cloud.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Frontend** | Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS v4, Lucide Icons |
| **Backend API** | FastAPI `0.115.6`, Uvicorn `0.32.1`, Pydantic v2 (`2.10.3`) |
| **ML / NLP** | `fastembed==0.10.0` (`sentence-transformers/all-MiniLM-L6-v2` ONNX), `onnxruntime==1.32.0`, `tokenizers==0.23.3`, `numpy==1.26.4` (no PyTorch, `pandas`, `scikit-learn`, or `scipy`) |
| **Rule Engine** | Regex & heuristic detectors for Urgency, Fear/Threat, Authority, Impersonation, Reward/Lure, URLs, and cross-field brand consistency |
| **Containers & Deploy** | Docker (`python:3.11-slim`, non-root user), `docker-compose.yml`, Render Blueprint (`render.yaml`), Vercel |

---

## Project Structure

```text
SocEngDetect/
├── backend/                          # Self-contained FastAPI inference service
│   ├── app/
│   │   ├── main.py                   # FastAPI app, lifespan model load, CORS, rate limiter, /health, /analyze
│   │   ├── detector.py               # Framework-independent module: load_models(), analyze(text)
│   │   ├── precompute_embeddings.py  # Build-time precomputation of 2,072 static pattern embeddings (.npz)
│   │   ├── schemas.py                # Pydantic request/response validation (1..5000 chars)
│   │   └── engine/                   # Streamlit-free detection engine & CSV/KB datasets (2,072 patterns)
│   ├── tests/
│   │   └── test_api.py               # Pytest suite (health, validation, sample shape & import checks)
│   ├── Dockerfile                    # python:3.11-slim, non-root user, pre-computes embeddings at build time
│   ├── requirements.txt              # Pinned slim ONNX dependencies
│   └── .env.example
├── frontend/                         # Next.js + TypeScript + Tailwind SOC Workbench UI
│   ├── src/
│   │   ├── app/                      # App Router layout, global styles, workbench page
│   │   ├── components/               # Navbar, AnalyzerPanel, TelemetryPanel, ThreatGauge, ArchitectureFooter
│   │   ├── lib/                      # Typed API client (cold-start aware) & preset threat scenarios
│   │   └── types/                    # TypeScript interfaces for API responses
│   ├── Dockerfile
│   └── .env.example
├── dashboard/                        # Legacy Streamlit UI (preserved as fallback)
├── nlp_pipeline/ & security_logic/   # Legacy root modules used by dashboard/app.py & evaluate.py
├── evaluate.py                       # Evaluation script over test_dataset.py
├── render.yaml                       # Render Free Tier Blueprint for backend/
├── docker-compose.yml                # Local full-stack container orchestration
└── README.md
```

---

## Local Setup

### Option A: Run Backend and Frontend Separately (Recommended for Dev)

#### 1. Backend (FastAPI)

Requires Python 3.11+.

```bash
cd backend
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# macOS/Linux
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env   # Windows PowerShell: Copy-Item .env.example .env

# Optional: precompute static embeddings once for ~1s startup
python -m app.precompute_embeddings

uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Wait until logs show `Application startup complete.` and check `http://localhost:8000/health`.

Run backend tests:

```bash
cd backend
pytest -v
```

#### 2. Frontend (Next.js)

Requires Node.js 20+ (tested with Node 22).

```bash
cd frontend
npm install
cp .env.example .env.local   # Windows PowerShell: Copy-Item .env.example .env.local
# Ensure .env.local contains: NEXT_PUBLIC_API_URL=http://localhost:8000

npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

### Option B: Run Both with Docker Compose

From the repository root:

```bash
docker compose up --build
```

- Frontend: [http://localhost:3000](http://localhost:3000)
- Backend API: [http://localhost:8000/health](http://localhost:8000/health)

### Option C: Legacy Streamlit Fallback

```bash
pip install -r requirements.txt
streamlit run dashboard/app.py
```

---

## API Reference

### `GET /health`

Returns model readiness and loaded pattern count.

```bash
curl http://localhost:8000/health
```

Example response:

```json
{
  "status": "ok",
  "models_loaded": true,
  "model_name": "all-MiniLM-L6-v2",
  "pattern_count": 2072
}
```

### `POST /analyze`

Analyzes a message (`text`: 1–5000 non-whitespace characters). Protected by an in-memory per-IP sliding-window rate limiter (`RATE_LIMIT_PER_MINUTE=60` by default).

```bash
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"text": "URGENT: Your bank account has been suspended. Verify your password immediately at http://paypa1-verify.xyz"}'
```

Example response (truncated for readability):

```json
{
  "risk_level": "HIGH",
  "verdict_title": "HIGH THREAT DETECTED",
  "attack_detected": true,
  "attack_type": "Credential Harvesting → Phishing Infrastructure",
  "categories": ["Fear/Threat", "Impersonation"],
  "rag_confidence": 95.0,
  "rule_confidence": 100.0,
  "overall_confidence": 100.0,
  "confidence_calculation": "Overall Confidence = (0.6 x 95.00) + (0.4 x 100.00)\n= 57.00 + 40.00\n= 97.00%\nURL analysis: 1 link(s), risk=100%\nAfter adjustments: 100.00%",
  "why_flagged": [
    "Rule-based indicators detected: urgency terms: urgent, immediately | authority markers: bank | sensitive requests: password",
    "Pattern features: 1 URL(s) found in the message.",
    "Pattern features: financial terms present: bank",
    "RAG similarity: top match is 74.78% similar to known urgency attack patterns."
  ],
  "urls": ["http://paypa1-verify.xyz"],
  "url_score": 100.0
}
```

---

## Measured Benchmarks & Evaluation Metrics

All numbers below were measured directly on local Windows Python 3.11; nothing is extrapolated or estimated.

### 1. Detection Accuracy (232 Labeled Samples)

Measured across `TEST_SAMPLES` (`172` samples: `84` attacks, `88` benign) and `VALIDATION_SAMPLES` (`60` samples: `40` attacks, `20` benign) from `test_dataset.py` using both `python evaluate.py --full` (PyTorch baseline) and the slim `fastembed` ONNX backend with precomputed embeddings:

| Metric | PyTorch Baseline (`evaluate.py --full`) | Slim `fastembed` ONNX + Precomputed `.npz` |
| :--- | :---: | :---: |
| **Test Set (`n=172`)** | Precision **92.1%**, Recall **97.6%**, F1 **94.8%**, Acc **94.8%** (`TP=82, FP=7, TN=81, FN=2`) | Precision **92.1%**, Recall **97.6%**, F1 **94.8%**, Acc **94.8%** (**0 mismatches**) |
| **Validation Set (`n=60`)** | Precision **92.9%**, Recall **97.5%**, F1 **95.1%**, Acc **93.3%** (`TP=39, FP=3, TN=17, FN=1`) | Precision **92.9%**, Recall **97.5%**, F1 **95.1%**, Acc **93.3%** (**0 mismatches**) |
| **Cosine Similarity vs. PyTorch** | Reference (`1.0`) | **mean `1.0` / min `1.0` / p5 `1.0` / max `1.0`** |

### 2. Footprint, Startup, Memory & Latency (Local Windows Python 3.11)

| Measurement | PyTorch Baseline (`torch 2.9.1+cpu` + `sentence-transformers`) | Slim `fastembed` ONNX + Precomputed `.npz` |
| :--- | :---: | :---: |
| **`site-packages` Install Size** | **986.9 MB** | **219.9 MB** *(incl. `pytest`/`pip`; `~195 MB` runtime-only)* |
| **Model + Embeddings on Disk** | **173.6 MB** (HF model cache) | **86.9 MB** (ONNX cache) + **3.04 MB** (`.npz`) |
| **Uvicorn Startup Time** | ~220 s *(cold import + runtime encode)* | **3.94 s** *(loads `.npz` in 0.07 s in-process)* |
| **Uvicorn RSS at Startup** | **565.7 MB** | **212.9 MB** |
| **Uvicorn RSS After Requests** | **558.6 MB** *(after 10 requests)* | **224.0 MB** *(after 20 varied requests incl. 4,900-char inputs)* |
| **In-Process `analyze()` Latency** | — | **44.0 ms** median, **202.4 ms** p95 *(20 varied requests)* |
| **HTTP `POST /analyze` Latency** | **129.5 ms** median *(10 requests)* | **54.6 ms** median, **216.7 ms** p95 *(20 varied requests)* |

> **Local Docker Verification Note:** Docker Desktop's Linux Engine daemon (`//./pipe/dockerDesktopLinuxEngine`) was not running on this machine, so Linux container RSS could not be measured locally. After deploying to Render Free Tier (512 MB RAM), verify your live Linux container memory in **Render Dashboard → your web service → Metrics → Memory** (confirming it sits safely below 512 MB).

---

## Beginner-Friendly Deployment Guide (Render Free Tier + Vercel)

### Step 1: Push Your Code to GitHub

Commit and push all changes on `main` to your GitHub repository.

### Step 2: Deploy the Backend on Render (Free Tier Docker)

1. Create a free account at [render.com](https://render.com) and click **New + → Web Service** (or **New + → Blueprint** to auto-read `render.yaml`).
2. Connect your GitHub repository and use these exact settings:
   - **Root Directory:** `backend`
   - **Language / Runtime:** `Docker`
   - **Dockerfile Path:** `./Dockerfile` *(relative to `backend/`)*
   - **Instance Type:** `Free` *(512 MB RAM, 0.1 CPU)*
   - **Health Check Path:** `/health`
   - **Docker Command:** Leave blank *(uses `Dockerfile` `CMD`: `uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1`)*
3. Add **Environment Variables**:
   - `ALLOWED_ORIGINS` = `http://localhost:3000` *(you will update this with your Vercel URL in Step 4)*
   - `RATE_LIMIT_PER_MINUTE` = `60`
   - `LOG_LEVEL` = `INFO`
4. Click **Create Web Service**. Once the build finishes and `https://<your-render-service>.onrender.com/health` returns `"status": "ok"`, copy your Render URL.
5. **Check live memory:** Open your service in Render → click the **Metrics** tab → inspect the **Memory** graph during/after test requests to verify usage remains well under `512 MB`.

### Step 3: Deploy the Frontend on Vercel

1. Go to [vercel.com/new](https://vercel.com/new) and import your GitHub repository.
2. Set **Root Directory** to `frontend`.
3. Confirm **Framework Preset** is `Next.js` (Build Command `npm run build`, Output Directory `.next`).
4. Under **Environment Variables**, add:
   - **Name:** `NEXT_PUBLIC_API_URL`
   - **Value:** `https://<your-render-service>.onrender.com` *(exact Render URL, no trailing slash)*
5. Click **Deploy** and copy your live Vercel URL (e.g. `https://socengdetect.vercel.app`).

### Step 4: Fix CORS After Deploying (Critical!)

1. Return to your Render Web Service → **Environment**.
2. Update `ALLOWED_ORIGINS` to include your exact Vercel URL (comma-separated, no trailing slashes):
   `https://socengdetect.vercel.app,http://localhost:3000`
3. Save changes (Render restarts the container automatically) and test your Vercel site!

---

## Known Limitations & Honest Failure Cases

- **False positives on certain benign notifications:** In the `evaluate.py --full` run, 7/88 test benign messages and 3/20 validation benign messages were flagged as threats (for example: `"Your dentist appointment is confirmed for Thursday 2 PM."`, `"Password changed successfully. If you didn't make this change, contact support."`, and `"Your appointment is confirmed for Tuesday at 2 PM. Reply YES to confirm."`). Overlap between generic SMS spam patterns (`spam.csv`) and confirmation phrasing causes elevated RAG similarity scores.
- **Bare domains without URL scheme:** `extract_urls` matches `http://`, `https://`, and `www.`, so scheme-less domains like `fb-security.cc` in `"Facebook alert: Someone logged in from new device. Secure at fb-security.cc"` are not extracted as URLs (one of the 2 test-set false negatives).
- **Non-Latin scripts:** Multilingual support relies on keyword mappings in `security_logic/multilingual_map.py` and an English-centric embedding model (`all-MiniLM-L6-v2`). Pure non-Latin attacks without mapped keywords can be missed (e.g. the Russian validation sample scored 9.0%, giving 7/8 = 87.5% multilingual recall).
- **Text-only heuristic inspection:** The backend does not perform live DNS lookups, WHOIS checks, or remote URL detonation by default, keeping analysis fast and privacy-preserving.
- **In-memory rate limiting:** The built-in rate limiter (`SlidingWindowRateLimiter`) stores counters per process in memory; if you scale horizontally across multiple workers/replicas, move rate limiting to Redis or an API gateway.

---

## License & Responsible Use

Intended for defensive cybersecurity education, awareness training, and research.
