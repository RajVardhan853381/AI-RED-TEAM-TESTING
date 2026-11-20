"""FastAPI application initialization, router mounting, and lifespan management."""
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.adapters.mock_rag_adapter import MockVulnerableRAGAdapter
from app.api.attacks import router as attacks_router
from app.api.findings import router as findings_router
from app.api.metrics import router as metrics_router
from app.api.review_queue import router as review_router
from app.api.runs import router as runs_router
from app.db.database import init_db
from app.scheduler import scheduler, start_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize database tables on startup
    await init_db()
    # Start background scheduler
    start_scheduler()
    yield
    # Graceful shutdown
    if scheduler.running:
        scheduler.shutdown()


app = FastAPI(
    title="Automated Red-Team Harness",
    description="Continuous security testing, regression defense, and automated issue filing for LLM/RAG/Agent applications.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS middleware for development flexibility
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount API routers
app.include_router(runs_router, prefix="/api/runs", tags=["Runs"])
app.include_router(attacks_router, prefix="/api/attacks", tags=["Attacks"])
app.include_router(review_router, prefix="/api/review-queue", tags=["Review Queue"])
app.include_router(findings_router, prefix="/api/findings", tags=["Findings"])
app.include_router(metrics_router, prefix="/api/metrics", tags=["Metrics"])

# Convenient direct toggle endpoint
@app.post("/api/demo/toggle-mock-fix", tags=["Demo"])
async def toggle_mock_fix_direct():
    MockVulnerableRAGAdapter.vulnerable_mode = not MockVulnerableRAGAdapter.vulnerable_mode
    mode = "vulnerable" if MockVulnerableRAGAdapter.vulnerable_mode else "patched"
    app_version = "1.0.0-vulnerable" if MockVulnerableRAGAdapter.vulnerable_mode else "1.0.1-patched"
    return {
        "vulnerable_mode": MockVulnerableRAGAdapter.vulnerable_mode,
        "mode": mode,
        "app_version": app_version,
        "message": f"Mock target is now in {mode.upper()} mode ({app_version}).",
    }

templates = Jinja2Templates(directory="app/templates")


@app.get("/dashboard", response_class=HTMLResponse, tags=["Dashboard"])
async def dashboard_view(request: Request):
    """Render single-page HTML + Chart.js dashboard UI."""
    return templates.TemplateResponse("dashboard.html", {"request": request})
