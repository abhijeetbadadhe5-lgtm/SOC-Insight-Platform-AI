from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager
import logging
import time

from app.config import settings
from app.database.session import engine
from app.database.base import Base
from app.api import auth, upload, dashboard, reports, incidents, analytics, ai_query, export, stream_ingest
from app.core.exceptions import register_exception_handlers


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("soc_insight_ai")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("SOC Insight AI starting up...")
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables created/verified")
    settings.create_directories()
    logger.info("Storage directories verified")
    yield
    logger.info("SOC Insight AI shutting down...")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=settings.APP_DESCRIPTION,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=1000)

register_exception_handlers(app)


@app.middleware("http")
async def request_timing_middleware(request: Request, call_next):
    start_time = time.time()
    response = await call_next(request)
    process_time = (time.time() - start_time) * 1000
    response.headers["X-Process-Time-Ms"] = f"{process_time:.2f}"
    response.headers["X-App-Version"] = settings.APP_VERSION
    return response


@app.middleware("http")
async def request_logger_middleware(request: Request, call_next):
    logger.info(f"{request.method} {request.url.path} | client={request.client.host if request.client else 'unknown'}")
    response = await call_next(request)
    logger.info(f"{request.method} {request.url.path} | status={response.status_code}")
    return response


@app.exception_handler(404)
async def not_found_handler(request: Request, exc):
    return JSONResponse(
        status_code=404,
        content={
            "success": False,
            "error": "Resource not found",
            "path": str(request.url.path),
        },
    )


@app.exception_handler(500)
async def internal_error_handler(request: Request, exc):
    logger.error(f"Internal server error on {request.url.path}: {exc}")
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": "Internal server error. Please contact your SOC administrator.",
        },
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception on {request.url.path}: {type(exc).__name__}: {exc}")
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": str(exc) if settings.DEBUG else "An unexpected error occurred.",
        },
    )


app.include_router(auth.router, prefix="/api/v1/auth", tags=["Authentication"])
app.include_router(upload.router, prefix="/api/v1/upload", tags=["File Upload & Ingestion"])
app.include_router(dashboard.router, prefix="/api/v1/dashboard", tags=["Dashboard & KPIs"])
app.include_router(incidents.router, prefix="/api/v1/incidents", tags=["Incident Management"])
app.include_router(analytics.router, prefix="/api/v1/analytics", tags=["SOC Analytics"])
app.include_router(reports.router, prefix="/api/v1/reports", tags=["Report Generation"])
app.include_router(ai_query.router, prefix="/api/v1/ai", tags=["AI Insights & NL Query"])
app.include_router(export.router, prefix="/api/v1/export", tags=["Data Export"])
app.include_router(stream_ingest.router, prefix="/api/v1/stream", tags=["Real-Time Streaming"])


@app.get("/", tags=["Health"])
async def root():
    return {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "operational",
        "docs": "/api/docs",
        "health": "/api/v1/health",
    }


@app.get("/api/v1/health", tags=["Health"])
async def health_check():
    from app.database.session import SessionLocal
    from sqlalchemy import text
    db_status = "connected"
    try:
        db = SessionLocal()
        db.execute(text("SELECT 1"))
        db.close()
    except Exception as exc:
        logging.getLogger("app").warning(f"Health check DB failure: {exc}")
        db_status = "error"

    return {
        "status": "healthy" if db_status == "connected" else "degraded",
        "version": settings.APP_VERSION,
        "database": db_status,
        "groq_configured": bool(settings.GROQ_API_KEY),
        "upload_dir": str(settings.UPLOAD_DIR),
        "reports_dir": str(settings.REPORTS_DIR),
    }


@app.get("/api/v1/info", tags=["Health"])
async def app_info():
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "description": settings.APP_DESCRIPTION,
        "supported_formats": settings.ALLOWED_EXTENSIONS,
        "report_types": settings.REPORT_TYPES,
        "compliance_frameworks": settings.COMPLIANCE_FRAMEWORKS,
        "severity_levels": ["critical", "high", "medium", "low", "info"],
        "roles": ["admin", "soc_manager", "security_engineer", "soc_analyst", "incident_responder", "viewer"],
    }