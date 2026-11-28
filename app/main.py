"""
App entry point. Adds rate limiting + CORS, mounts routes, and runs the
escalation check at startup and every 15 minutes.
Run locally:  uvicorn app.main:app --reload
"""
from contextlib import asynccontextmanager

from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import FRONTEND_URLS
from app.middleware.rate_limit import rate_limit
from app.routers import audit, broadcasts, files, requests, users
from app.services import escalation


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        escalation.run()  # catch up on anything missed while the server slept
    except Exception as error:
        print("Startup escalation check failed:", error)
    scheduler = BackgroundScheduler()
    scheduler.add_job(escalation.run, "interval", minutes=15)
    scheduler.start()
    yield
    scheduler.shutdown()


app = FastAPI(title="Secure Share API", lifespan=lifespan)

app.middleware("http")(rate_limit)
app.add_middleware(  # added last = runs first, so even 429 replies carry CORS headers
    CORSMiddleware,
    allow_origins=FRONTEND_URLS,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Integrity", "X-Signature"],
)

for module in (files, requests, audit, broadcasts, users):
    app.include_router(module.router)


@app.get("/")
def health():
    """Also used to wake the server before a demo."""
    return {"status": "ok"}
