"""
Vercel Serverless Function entry point.
Wraps the existing FastAPI app so Vercel can serve it as a Python function.
All /api/* requests are routed here by vercel.json.
"""
import sys
import os

# Make sure the backend package is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

# Force SQLite for Vercel (no Postgres available in serverless)
# Use /tmp because that's the only writable directory on Vercel
os.environ.setdefault("DB_URL", "sqlite:///tmp/cybersleuth.db")
os.environ.setdefault("MOCK_LLM", "true")
os.environ.setdefault("SECRET_KEY", "vercel-cybersleuth-secret-change-me-32chars!")

from app.main import app  # noqa: E402  – the FastAPI application

# Vercel's Python runtime looks for an `app` variable (ASGI/WSGI).
# Exporting the FastAPI app directly works with @vercel/python.
