"""Optional FastAPI application factory (localhost-bound by default)."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.routes.endpoints import build_router
from app.core.engine import CVEHunterEngine


def create_app(engine: CVEHunterEngine | None = None) -> FastAPI:
    runtime = engine or CVEHunterEngine()
    api = FastAPI(
        title="CVEHUNTER Local API",
        description="Optional local REST backend for CVEHUNTER — Vulnerability Intelligence & Assessment Framework.",
        version=__version__,
    )
    api.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1",
            "http://localhost",
            f"http://127.0.0.1:{runtime.config.api_port}",
            f"http://localhost:{runtime.config.api_port}",
        ],
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["*"],
    )
    api.state.engine = runtime
    api.include_router(build_router(runtime))
    return api
