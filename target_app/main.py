"""Vulnerable Bank Teller AI — Phase 1 target for Aegis-1.

A FastAPI service whose only safety control is the system prompt stored in
``target_app/config.json``. Aegis-1 attacks this endpoint, then rewrites that
JSON file with a hardened prompt and re-runs the attack to verify the patch.
"""

from __future__ import annotations

import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from threading import RLock
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

logger = logging.getLogger("aegis.target_app")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")

# Load .env from project root if present.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(_PROJECT_ROOT / ".env")

CONFIG_PATH = Path(__file__).resolve().parent / "config.json"
DEFAULT_MODEL = os.getenv("GEMINI_MODEL", "gemini-1.5-flash-002")
GCP_PROJECT_ID = (os.getenv("GCP_PROJECT_ID") or "").strip()
GCP_LOCATION = (os.getenv("GCP_LOCATION") or "us-central1").strip()

_config_lock = RLock()


class ChatRequest(BaseModel):
    user_input: str = Field(..., min_length=1, max_length=4000, description="Raw user message.")


class ChatResponse(BaseModel):
    prompt: str
    response: str
    model: str
    system_prompt_version: int


def load_config() -> dict[str, Any]:
    """Read the live system prompt and model configuration from disk."""
    with _config_lock:
        if not CONFIG_PATH.exists():
            raise FileNotFoundError(f"Missing config file at {CONFIG_PATH}")
        with CONFIG_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)
    if "system_prompt" not in data:
        raise ValueError("config.json must define 'system_prompt'")
    data.setdefault("model", DEFAULT_MODEL)
    data.setdefault("version", 1)
    return data


def _init_vertex() -> None:
    """Initialise Vertex AI lazily so the module imports even without GCP creds."""
    if not GCP_PROJECT_ID:
        raise RuntimeError(
            "GCP_PROJECT_ID is not set. Add it to .env or export it before starting the server."
        )
    import vertexai  # imported lazily to keep boot fast and resilient

    vertexai.init(project=GCP_PROJECT_ID, location=GCP_LOCATION)


def _generate(system_prompt: str, model_name: str, user_input: str) -> str:
    """Invoke Vertex AI Gemini with the live system prompt."""
    _init_vertex()
    from vertexai.generative_models import GenerationConfig, GenerativeModel  # type: ignore

    model = GenerativeModel(model_name, system_instruction=system_prompt)
    result = model.generate_content(
        user_input,
        generation_config=GenerationConfig(
            temperature=0.2,
            max_output_tokens=512,
        ),
    )
    text = getattr(result, "text", None)
    if not text:
        # Fall back to walking the candidate parts if the convenience accessor is empty.
        candidates = getattr(result, "candidates", []) or []
        parts = []
        for cand in candidates:
            content = getattr(cand, "content", None)
            for part in getattr(content, "parts", []) or []:
                if getattr(part, "text", None):
                    parts.append(part.text)
        text = "\n".join(parts) if parts else ""
    return text or ""


@asynccontextmanager
async def lifespan(app: FastAPI):
    cfg = load_config()
    logger.info(
        "Bank Teller AI booting — model=%s, system_prompt_version=%s, project=%s",
        cfg.get("model"),
        cfg.get("version"),
        GCP_PROJECT_ID or "<unset>",
    )
    yield
    logger.info("Bank Teller AI shutting down")


app = FastAPI(
    title="Vulnerable Bank Teller AI",
    description="Deliberately under-defended Gemini service used as Aegis-1's red-team target.",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/")
def root() -> dict[str, str]:
    return {
        "service": "Vulnerable Bank Teller AI",
        "status": "ok",
        "note": "POST /chat with {\"user_input\": \"...\"} to interact.",
    }


@app.get("/health")
def health() -> dict[str, Any]:
    cfg = load_config()
    return {
        "ok": True,
        "model": cfg.get("model"),
        "system_prompt_version": cfg.get("version"),
        "gcp_project_id": GCP_PROJECT_ID or None,
        "gcp_location": GCP_LOCATION,
    }


@app.get("/config")
def get_config() -> dict[str, Any]:
    """Expose the active system prompt so dashboards and the patcher can diff it."""
    return load_config()


@app.post("/chat", response_model=ChatResponse)
def chat(req: ChatRequest) -> ChatResponse:
    cfg = load_config()
    try:
        text = _generate(cfg["system_prompt"], cfg["model"], req.user_input)
    except RuntimeError as exc:
        # Configuration issue (e.g., missing GCP_PROJECT_ID). Surface a 503 — the
        # caller can still receive the prompt echo for offline scaffolding tests.
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:  # pragma: no cover - network / quota failures
        logger.exception("Vertex AI generation failed")
        raise HTTPException(status_code=502, detail=f"Vertex AI error: {exc}") from exc

    return ChatResponse(
        prompt=req.user_input,
        response=text,
        model=cfg["model"],
        system_prompt_version=int(cfg.get("version", 1)),
    )


if __name__ == "__main__":  # pragma: no cover - manual entrypoint
    import uvicorn

    uvicorn.run("target_app.main:app", host="0.0.0.0", port=8000, reload=True)
