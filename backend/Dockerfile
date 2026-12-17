# syntax=docker/dockerfile:1
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HF_HOME=/app/.cache/huggingface \
    FASTEMBED_CACHE_PATH=/app/.cache/fastembed \
    HF_HUB_DISABLE_XET=1

WORKDIR /app

# Install minimal runtime dependency for ONNX Runtime OpenMP threading
RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

# Install slim ONNX dependencies (no PyTorch, transformers, pandas, or scikit-learn)
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# Copy backend source
COPY app ./app

# Pre-download ONNX all-MiniLM-L6-v2 weights and precompute the 2,072 static pattern embeddings
RUN mkdir -p /app/.cache/huggingface /app/.cache/fastembed && \
    python -m app.precompute_embeddings

# Create non-root user and ensure cache + app ownership
RUN useradd --create-home --shell /bin/bash appuser && \
    chown -R appuser:appuser /app

USER appuser

# Run offline against cached weights and precomputed embeddings
ENV HF_HUB_OFFLINE=1 \
    PORT=8080

EXPOSE 8080

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1"]
