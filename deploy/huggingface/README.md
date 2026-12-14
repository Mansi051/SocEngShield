---
title: Social Engineering Detection API
emoji: 🛡️
colorFrom: red
colorTo: zinc
sdk: docker
app_port: 7860
pinned: false
---

# Social Engineering Attack Detection — FastAPI Backend (Hugging Face Spaces)

This directory contains the configuration for deploying the `backend/` FastAPI service to **Hugging Face Spaces (Docker SDK)**, which provides 16 GB RAM on its free tier (recommended if Render's 512 MB free tier runs out of memory while loading PyTorch + `all-MiniLM-L6-v2`).

## How to Deploy to Hugging Face Spaces

1. Create a new Space at [huggingface.co/new-space](https://huggingface.co/new-space):
   - **Space name**: e.g. `socengdetect-api`
   - **SDK**: **Docker** -> **Blank**
   - **Hardware**: **CPU basic (2 vCPU · 16 GB RAM · Free)**
2. Clone your new Space repo locally, or upload files in the Hugging Face web UI:
   - Copy **this file** (`deploy/huggingface/README.md`) to the root of the Space repo as `README.md` (the YAML front-matter above tells HF Spaces to build with Docker on port `7860`).
   - Copy everything inside `backend/` (`app/`, `Dockerfile`, `requirements.txt`, `.env.example`) to the root of the Space repo.
   - Or, if pushing from this repo's `backend/` folder, include this `README.md` at the Space root alongside `Dockerfile`, `requirements.txt`, and `app/`.
3. In the Space **Settings -> Variables and secrets**, add:
   - `ALLOWED_ORIGINS`: `https://<your-vercel-app>.vercel.app,http://localhost:3000`
   - `RATE_LIMIT_PER_MINUTE`: `60`
   - `LOG_LEVEL`: `INFO`
   - Note: Hugging Face Spaces injects `PORT=7860` automatically (and `app_port: 7860` above routes traffic to it). `backend/Dockerfile` reads `$PORT` automatically.
4. Push to the Space repo. Hugging Face will build the Docker image (pre-downloading `all-MiniLM-L6-v2` at build time) and expose your API at:
   `https://<your-hf-username>-socengdetect-api.hf.space`
5. Verify `/health`:
   `https://<your-hf-username>-socengdetect-api.hf.space/health`
