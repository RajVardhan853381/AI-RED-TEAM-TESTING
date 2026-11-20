"""Async token-bucket rate limiter to prevent flooding target applications."""
import asyncio
import time


class AsyncRateLimiter:
    """Async token-bucket rate limiter."""

    def __init__(self, rate_per_second: float):
        self.min_interval = 1.0 / max(rate_per_second, 0.1)
        self._lock = asyncio.Lock()
        self._last_call = 0.0

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait_time = self.min_interval - (now - self._last_call)
            if wait_time > 0:
                await asyncio.sleep(wait_time)
            self._last_call = time.monotonic()
