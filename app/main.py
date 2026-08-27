import os
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse

from app.db.database import init_db, seed_initial_data
from app.api import auth, cases, documents, audit, share, admin, search

# Lifespan context for DB init and seed
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize tables and seed initial demo data
    init_db()
    seed_initial_data()
    yield
    # Shutdown logic if any

app = FastAPI(
    title="Secure Digital Document Management System (SDDMS)",
    description="Evidence-Grade Legal & Investigation Document Repository with End-to-End Cryptography and Tamper-Evident Chain of Custody",
    version="1.0.0",
    lifespan=lifespan
)

# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API Routers
app.include_router(auth.router)
app.include_router(cases.router)
app.include_router(documents.router)
app.include_router(audit.router)
app.include_router(share.router)
app.include_router(admin.router)
app.include_router(search.router)

# Mount Static Files
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
async def serve_index():
    """Serve the primary SDDMS Single Page Application."""
    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return HTMLResponse("<h2>SDDMS API is active. Frontend index.html not found in static folder.</h2>")


@app.get("/share/{token}")
async def serve_share_portal(token: str):
    """Serve the public view-only watermarked sharing portal."""
    index_path = STATIC_DIR / "index.html"
    return FileResponse(str(index_path))


@app.get("/health")
async def health_check():
    """System health check endpoint."""
    return {"status": "HEALTHY", "system": "SDDMS Legal Cryptographic Vault", "fips_compliant": True}
