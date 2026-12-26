"""Thread-safe in-memory sliding-window rate limiter for sensitive vault endpoints.

For multi-instance cloud deployments, combine this with edge/reverse-proxy rate limiting.
"""
from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque


class RateLimitExceeded(Exception):
    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("Too many requests. Please try again later.")
        self.retry_after_seconds = max(1, retry_after_seconds)


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, bucket: str, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            entries = self._hits[bucket]
            while entries and entries[0] <= cutoff:
                entries.popleft()
            if len(entries) >= limit:
                retry_after = math.ceil(entries[0] + window_seconds - now)
                raise RateLimitExceeded(retry_after)
            entries.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


vault_rate_limiter = SlidingWindowRateLimiter()
