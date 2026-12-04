"""Простой ограничитель частоты запросов по IP (в памяти процесса)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Callable

WINDOW_SECONDS = 60.0


class SlidingWindowRateLimiter:
    """Не больше ``limit`` запросов на ключ за скользящее окно в минуту.

    Состояние живёт в памяти: после перезапуска счётчики обнуляются,
    для одного пользователя и одного процесса этого достаточно.
    """

    def __init__(self, limit: int, clock: Callable[[], float] = time.monotonic):
        self._limit = limit
        self._clock = clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self._clock()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] >= WINDOW_SECONDS:
                hits.popleft()

            if len(hits) >= self._limit:
                return False

            hits.append(now)
            self._forget_idle_keys(now)

            return True

    def _forget_idle_keys(self, now: float) -> None:
        # Не даём словарю расти бесконечно от разовых IP
        idle = [key for key, hits in self._hits.items() if not hits or now - hits[-1] >= WINDOW_SECONDS]
        for key in idle:
            del self._hits[key]
