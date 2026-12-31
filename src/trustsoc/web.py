"""Modular FastAPI application with custom pink OpenAPI docs, SSE streaming, and React SPA hosting."""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from trustsoc.api.routes_pipeline import router as pipeline_router
from trustsoc.api.routes_security import router as security_router
from trustsoc.api.routes_system import router as system_router
from trustsoc.api.state import PRESET_SCENARIOS, SESSION_STATE
from trustsoc.defenses import get_default_injection_guard

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_ASSETS_DIR = _STATIC_DIR / "assets"
_ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "artifacts"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Warm up deterministic ML InjectionGuardClassifier at server startup."""
    del app
    get_default_injection_guard()
    SESSION_STATE.guard_warmed_up = True
    yield


app = FastAPI(
    title="TrustSOC // Rose Atelier Cyber-Forensic API",
    version="0.4.0",
    description=(
        "Trust-Aware Multi-Agent SOC Investigation Core: Field-Stratified Telemetry (TP-SOC), "
        "Deterministic Anti-Concealment Verification (EGV-AC), Capability-Gated OPA Policy (Pi_OPA), "
        "Merkle Inclusion Proofs, NetworkX Non-Interference DAG, and 2,402-State Formal Prover."
    ),
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_forensic_headers(request: Request, call_next: Any) -> Response:
    t0 = time.perf_counter()
    response: Response = await call_next(request)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    response.headers["X-Process-Time-Ms"] = str(elapsed_ms)
    response.headers["X-TrustSOC-Lattice"] = "T0<T1<T2<T3"
    return response


app.include_router(pipeline_router)
app.include_router(security_router)
app.include_router(system_router)

if _ASSETS_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(_ASSETS_DIR)), name="react-assets")

if _ARTIFACTS_DIR.exists():
    app.mount("/artifacts", StaticFiles(directory=str(_ARTIFACTS_DIR)), name="research-artifacts")


@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def index() -> HTMLResponse:
    html_path = _STATIC_DIR / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.api_route("/docs", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
@app.api_route("/docs/", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def custom_pink_react_docs() -> HTMLResponse:
    """Serve the React Rose Atelier OpenAPI Studio at /docs."""
    html_path = _STATIC_DIR / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.api_route("/swagger-raw", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def custom_pink_swagger() -> HTMLResponse:
    """Fallback Swagger UI for raw OpenAPI inspection."""
    base = get_swagger_ui_html(
        openapi_url="/openapi.json",
        title="TrustSOC API Studio \u273f Swagger",
        swagger_ui_parameters={"docExpansion": "list", "defaultModelsExpandDepth": 1},
    )
    pink_theme_css = """
    <style>
      body { background: linear-gradient(155deg, #fff6f9 0%, #fdeaf2 100%) !important; }
      .swagger-ui .topbar { background: linear-gradient(90deg, #ff7eb3 0%, #e64980 100%) !important; }
      .swagger-ui .info .title { color: #b81d50 !important; font-family: Georgia, serif !important; font-style: italic !important; }
    </style>
    """
    html = base.body.decode("utf-8").replace("</head>", f"{pink_theme_css}</head>")
    return HTMLResponse(content=html)


@app.get("/redoc", response_class=HTMLResponse, include_in_schema=False)
def custom_redoc() -> HTMLResponse:
    return get_redoc_html(openapi_url="/openapi.json", title="TrustSOC API Reference \u273f ReDoc")


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    import uvicorn

    uvicorn.run(app, host=host, port=port)


__all__ = ["PRESET_SCENARIOS", "app", "run_server"]


if __name__ == "__main__":
    run_server()
