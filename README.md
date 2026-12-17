# Social Engineering Attack Detection System

A production-style split-architecture application that detects social engineering attacks (phishing, Business Email Compromise, credential harvesting, OTP theft, reward scams, and pretexting) by combining semantic Retrieval-Augmented Generation (`all-MiniLM-L6-v2` via ONNX Runtime / `fastembed` over 2,072 attack patterns) with a multi-signal heuristic rule engine and bidirectional signal fusion.

> **Live Demo**
> - **Frontend Demo (Vercel):** `https://soc-eng-shield.vercel.app/` 
> - **Backend API Health (Render Free Tier):** `https://socengshield.onrender.com/health` 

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
