# Social Engineering Attack Detection System

A production-style split-architecture application that detects social engineering attacks (phishing, Business Email Compromise, credential harvesting, OTP theft, reward scams, and pretexting) by combining semantic Retrieval-Augmented Generation (`sentence-transformers/all-MiniLM-L6-v2` over 2,072 attack patterns) with a multi-signal heuristic rule engine and bidirectional signal fusion.

> **Live Demo & Screenshots**
> - **Frontend Demo (Vercel):** `https://<your-vercel-app>.vercel.app` *(placeholder — replace after deploying)*
> - **Backend API Health (HF Spaces / Render):** `https://<your-backend-url>/health` *(placeholder — replace after deploying)*
> - **Screenshots:** *(Add screenshots of the analyzer form, risk verdict card, signal breakdown, and matched RAG patterns in `docs/screenshots/` and link them here.)*

---

## Architecture Overview

```text
+----------------------------------+         HTTPS (JSON)         +-----------------------------------------+
|        Next.js Frontend          |  ------------------------->  |            FastAPI Backend              |
|  TypeScript + Tailwind (Vercel)  |    POST /analyze             |      Uvicorn + Python 3.11 (Docker)     |
|                                  |    GET  /health              |                                         |
|  - Message Inspector & Examples  |  <-------------------------  |  Startup Lifespan (loads once):         |
|  - Cold-start status indicator   |    Verdict, scores, signals  |   - all-MiniLM-L6-v2 embedding model    |
|  - Highlighted spans & advice    |                              |   - 2,072 RAG pattern embeddings        |
+----------------------------------+                              |                                         |
                                                                  |  Per-Request Pipeline:                  |
                                                                  |   1. Obfuscation & multilingual norm.   |
                                                                  |   2. Cosine-similarity RAG (60%)        |
                                                                  |   3. 5-signal Rule Engine + URLs (40%)  |
                                                                  |   4. Bidirectional fusion & explanation |
                                                                  +-----------------------------------------+
```

### Why the Architecture Is Split (Vercel + FastAPI Docker)

Originally this project was a monolithic Streamlit app (`dashboard/app.py`). Splitting it into a **Next.js frontend on Vercel** and a **FastAPI backend on Hugging Face Spaces / Render** solves two production constraints:

1. **Serverless bundle size limits:** Vercel Serverless Functions have a 250 MB unzipped deployment limit. PyTorch (`torch`), `transformers`, `sentence-transformers`, `scikit-learn`, and the `all-MiniLM-L6-v2` weights far exceed that limit.
2. **Model lifecycle & memory:** Loading `all-MiniLM-L6-v2` and encoding 2,072 reference patterns into memory takes ~540–566 MB of RAM and ~1–3 minutes on a cold CPU start. A long-lived FastAPI container loads the model **once at startup** (`lifespan`) and serves subsequent `/analyze` requests in ~130 ms median locally, whereas serverless functions would have to reload weights on cold invocations.

> **Fallback Demo:** The original Streamlit dashboard (`dashboard/app.py`) is preserved untouched so you can still run `streamlit run dashboard/app.py` locally or on Streamlit Cloud.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Frontend** | Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS v4, Lucide Icons |
| **Backend API** | FastAPI `0.115.6`, Uvicorn `0.32.1`, Pydantic v2 (`2.10.3`) |
| **ML / NLP** | `sentence-transformers` (`all-MiniLM-L6-v2`), CPU PyTorch, `scikit-learn` cosine similarity, `pandas`, `numpy` |
| **Rule Engine** | Regex & heuristic detectors for Urgency, Fear/Threat, Authority, Impersonation, Reward/Lure, URLs, and cross-field brand consistency |
| **Containers & CI/CD** | Docker (`python:3.11-slim`, non-root user), `docker-compose.yml`, Render Blueprint (`render.yaml`), Hugging Face Spaces Docker SDK (`deploy/huggingface/`), Vercel |

---

## Project Structure

```text
SocEngDetect/
├── backend/                          # Self-contained FastAPI inference service
│   ├── app/
│   │   ├── main.py                   # FastAPI app, lifespan model load, CORS, rate limiter, /health, /analyze
│   │   ├── detector.py               # Framework-independent module: load_models(), analyze(text)
│   │   ├── schemas.py                # Pydantic request/response validation (1..5000 chars)
│   │   └── engine/                   # Streamlit-free detection engine & pattern datasets (2,072 patterns)
│   ├── tests/
│   │   └── test_api.py               # Pytest suite (health, validation, sample shape checks)
│   ├── Dockerfile                    # CPU-only PyTorch, non-root user, pre-downloads all-MiniLM-L6-v2
│   ├── requirements.txt              # Pinned runtime & test dependencies (CPU torch index)
│   └── .env.example
├── frontend/                         # Next.js + TypeScript + Tailwind single-page UI
│   ├── src/
│   │   ├── app/                      # App Router layout, global styles, main page
│   │   ├── components/               # AnalyzerForm, ResultCard, HowItWorks, ThemeToggle
│   │   ├── lib/                      # Typed API client (cold-start aware) & clickable examples
│   │   └── types/                    # TypeScript interfaces for API responses
│   ├── Dockerfile
│   └── .env.example
├── deploy/
│   └── huggingface/
│       └── README.md                 # Hugging Face Spaces Docker SDK metadata & setup guide
├── dashboard/                        # Legacy Streamlit UI (preserved as fallback)
├── nlp_pipeline/ & security_logic/   # Legacy root modules used by dashboard/app.py & evaluate.py
├── evaluate.py                       # Evaluation script over test_dataset.py
├── render.yaml                       # Render Blueprint for backend/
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

uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Wait until logs show `Application startup complete.` (first run downloads `all-MiniLM-L6-v2`, ~80 MB, and encodes the 2,072 RAG patterns). Check `http://localhost:8000/health`.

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

## Evaluation Metrics (Existing Benchmark Suite)

The metrics below were obtained directly by running the repository's evaluation script (`python evaluate.py --full`) against the curated `TEST_SAMPLES` (172 samples: 84 attacks, 88 benign) and `VALIDATION_SAMPLES` (60 samples: 40 attacks, 20 benign) in `test_dataset.py`:

| Metric | Test Set (`n=172`) | Validation Set (`n=60`) |
| :--- | :---: | :---: |
| **Precision** | 92.1% (`TP=82, FP=7`) | 92.9% (`TP=39, FP=3`) |
| **Recall** | 97.6% (`FN=2`) | 97.5% (`FN=1`) |
| **F1 Score** | 94.8% | 95.1% |
| **Accuracy** | 94.8% | 93.3% |
| **URL Attack Recall** | 100.0% (`14/14`) | N/A (`0` URL samples) |
| **QR Phishing Recall** | N/A | 100.0% (`5/5`) |
| **Multilingual Recall** | N/A | 87.5% (`7/8`) |

> **Resource & Latency Observations (Local CPU):**
> - Backend RSS memory after model + 2,072-pattern load: **540.5 MB** (`detector.py` standalone) and **565.7 MB** (`uvicorn` ready) / **558.6 MB** (after requests).
> - Because this exceeds Render's 512 MB free-tier RAM limit, **Hugging Face Spaces (Docker SDK, 16 GB RAM free tier)** is recommended for free hosting.
> - Median `/analyze` HTTP latency measured locally across 10 requests: **129.5 ms**.

---

## Beginner-Friendly Deployment Guide

### Step 1: Push Your Code to GitHub

Commit and push all changes on `main` to your GitHub repository.

### Step 2: Deploy the Backend

Choose **Option A (Recommended — Hugging Face Spaces, 16 GB RAM Free)** or **Option B (Render — note 512 MB free RAM limit)**.

#### Option A: Hugging Face Spaces (Docker SDK — Recommended)

1. Create a free account at [huggingface.co](https://huggingface.co) and click **New Space** (`huggingface.co/new-space`).
2. Enter a Space name (e.g. `socengdetect-api`), select **SDK: Docker** -> **Blank**, and choose **CPU basic (16 GB RAM · Free)**.
3. Copy `deploy/huggingface/README.md` to the root of your Space repository as `README.md`, and copy everything inside `backend/` (`app/`, `Dockerfile`, `requirements.txt`, `.env.example`) to the root of the Space repository.
4. In the Space **Settings -> Variables and secrets**, add:
   - `ALLOWED_ORIGINS` = `http://localhost:3000` *(you will update this with your Vercel URL in Step 4)*
   - `RATE_LIMIT_PER_MINUTE` = `60`
   - `LOG_LEVEL` = `INFO`
5. Push to the Space repo. Once the build finishes and `/health` returns `"status": "ok"`, copy your Space URL (e.g. `https://<username>-socengdetect-api.hf.space`).

#### Option B: Render (via `render.yaml` or Manual Web Service)

> **RAM Warning:** Local Uvicorn RSS measured **565.7 MB** after model load, which exceeds Render's 512 MB free tier. Use a paid Render plan (Standard, 2 GB RAM) or Hugging Face Spaces if Render crashes with an Out-Of-Memory error.

1. In the Render Dashboard, click **New + -> Web Service** (or **Blueprint** to auto-read `render.yaml`).
2. Connect your GitHub repo and enter:
   - **Root Directory:** `backend`
   - **Environment / Runtime:** `Docker`
   - **Dockerfile Path:** `./Dockerfile`
   - **Health Check Path:** `/health`
3. Add Environment Variables:
   - `ALLOWED_ORIGINS` = `http://localhost:3000`
   - `RATE_LIMIT_PER_MINUTE` = `60`
   - `LOG_LEVEL` = `INFO`
4. Deploy and copy your Render URL (e.g. `https://socengdetect-api.onrender.com`).

### Step 3: Deploy the Frontend on Vercel

1. Go to [vercel.com/new](https://vercel.com/new) and import your GitHub repository.
2. Set **Root Directory** to `frontend`.
3. Confirm **Framework Preset** is `Next.js` (Build Command `npm run build`, Output Directory `.next`).
4. Under **Environment Variables**, add:
   - **Name:** `NEXT_PUBLIC_API_URL`
   - **Value:** Your backend URL from Step 2 (e.g. `https://<username>-socengdetect-api.hf.space`, **no trailing slash**).
5. Click **Deploy** and copy your live Vercel URL (e.g. `https://socengdetect.vercel.app`).

### Step 4: Fix CORS After Deploying (Critical!)

1. Go back to your backend host (**Hugging Face Space Settings -> Variables** or **Render Dashboard -> Environment**).
2. Update `ALLOWED_ORIGINS` to include your exact Vercel URL (comma-separated, no spaces or trailing slashes):
   `https://socengdetect.vercel.app,http://localhost:3000`
3. Trigger a **Restart / Redeploy** of the backend so it picks up the new `ALLOWED_ORIGINS` value.
4. Open your Vercel URL and test analyzing an example message!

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
