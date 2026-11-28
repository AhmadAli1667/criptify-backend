"""
Rate limiter: at most RATE_LIMIT requests per endpoint, per client IP, per hour.
Counts are kept in memory (the backend runs as a single server on Render).
"""
import time

from fastapi import Request
from fastapi.responses import JSONResponse

from app.core.config import RATE_LIMIT, RATE_WINDOW_SECONDS
from app.services import audit

hits: dict[tuple[str, str], tuple[float, int]] = {}  # (ip, path) -> (window start, count)


async def rate_limit(request: Request, call_next):
    forwarded = request.headers.get("x-forwarded-for")
    ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "?")
    key = (ip, request.url.path)

    now = time.time()
    start, count = hits.get(key, (now, 0))
    if now - start > RATE_WINDOW_SECONDS:
        start, count = now, 0
    count += 1
    hits[key] = (start, count)

    if count > RATE_LIMIT:
        if count == RATE_LIMIT + 1:
            audit.log("RATE_LIMITED", detail=f"{ip} on {request.url.path}")
        return JSONResponse({"detail": "Too many requests, try again later"}, status_code=429)
    return await call_next(request)
