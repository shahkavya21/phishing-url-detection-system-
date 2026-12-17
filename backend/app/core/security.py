"""Security middleware, sliding-window rate limiter, and request observability."""

from __future__ import annotations

import logging
import math
import threading
import time
from collections import deque
from uuid import uuid4

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

logger = logging.getLogger("linkcheck.api")


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by client IP."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str, now: float | None = None) -> tuple[bool, int, int]:
        """Return (allowed, remaining_requests, retry_after_seconds)."""
        current = time.monotonic() if now is None else now
        cutoff = current - self.window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                oldest = bucket[0]
                retry_after = max(1, math.ceil(self.window_seconds - (current - oldest)))
                return False, 0, retry_after

            bucket.append(current)
            remaining = max(0, self.max_requests - len(bucket))

            # Evict stale empty buckets opportunistically to bound memory.
            if len(self._buckets) > 2048:
                stale = [k for k, v in self._buckets.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    self._buckets.pop(k, None)

            return True, remaining, 0

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets (used by tests)."""
        with self._lock:
            self._buckets.clear()


def _extract_client_key(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        first_hop = forwarded_for.split(",")[0].strip()
        if first_hop:
            return first_hop
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SecurityHardeningMiddleware(BaseHTTPMiddleware):
    """Attach security headers, request IDs, timing headers, and optional rate limiting."""

    def __init__(
        self,
        app,
        *,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        rate_limit_enabled: bool = True,
    ) -> None:
        super().__init__(app)
        self.rate_limiter = rate_limiter
        self.rate_limit_enabled = rate_limit_enabled

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        request_id = request.headers.get("x-request-id") or str(uuid4())
        started = time.perf_counter()

        # Apply rate limiting to write/analysis API endpoints (exclude health & docs).
        is_rate_limited_path = request.url.path.startswith("/api/v1/") and not (
            request.url.path == "/api/v1/health" and request.method == "GET"
        )
        rate_headers: dict[str, str] = {}

        if (
            self.rate_limit_enabled
            and self.rate_limiter is not None
            and is_rate_limited_path
            and request.method != "OPTIONS"
        ):
            client_key = _extract_client_key(request)
            allowed, remaining, retry_after = self.rate_limiter.check(client_key)
            rate_headers = {
                "X-RateLimit-Limit": str(self.rate_limiter.max_requests),
                "X-RateLimit-Remaining": str(remaining),
            }
            if not allowed:
                response = JSONResponse(
                    status_code=429,
                    content={
                        "detail": "Rate limit exceeded. Please wait before submitting additional requests.",
                        "request_id": request_id,
                    },
                    headers={
                        **rate_headers,
                        "Retry-After": str(retry_after),
                    },
                )
                self._apply_security_headers(response, request_id, started, request.url.path)
                return response

        response = await call_next(request)
        for header_name, header_val in rate_headers.items():
            response.headers[header_name] = header_val
        self._apply_security_headers(response, request_id, started, request.url.path)

        logger.info(
            "%s %s -> %s (%.2fms) req=%s",
            request.method,
            request.url.path,
            response.status_code,
            (time.perf_counter() - started) * 1000.0,
            request_id,
        )
        return response

    @staticmethod
    def _apply_security_headers(
        response: Response,
        request_id: str,
        started: float,
        path: str,
    ) -> None:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.2f}"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
