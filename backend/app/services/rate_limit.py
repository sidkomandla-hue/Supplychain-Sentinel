from collections import OrderedDict, deque
from math import ceil
from threading import Lock
from time import monotonic


class LoginRateLimiter:
    def __init__(
        self,
        *,
        attempts: int = 5,
        window_seconds: int = 60,
        max_clients: int = 10_000,
    ) -> None:
        self.attempts = attempts
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._attempts: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = Lock()

    def retry_after(self, client_key: str, now: float | None = None) -> int | None:
        current_time = monotonic() if now is None else now
        with self._lock:
            timestamps = self._attempts.get(client_key)
            if timestamps is not None:
                while (
                    timestamps
                    and current_time - timestamps[0] >= self.window_seconds
                ):
                    timestamps.popleft()
                if timestamps:
                    self._attempts.move_to_end(client_key)
                    if len(timestamps) >= self.attempts:
                        return max(
                            1,
                            ceil(
                                self.window_seconds
                                - (current_time - timestamps[0])
                            ),
                        )
                else:
                    del self._attempts[client_key]

            if client_key not in self._attempts:
                if len(self._attempts) >= self.max_clients:
                    self._remove_expired(current_time)
                if len(self._attempts) >= self.max_clients:
                    return self.window_seconds
                self._attempts[client_key] = deque()

            self._attempts[client_key].append(current_time)
            return None

    def _remove_expired(self, current_time: float) -> None:
        expired_keys = [
            key
            for key, timestamps in self._attempts.items()
            if not timestamps
            or current_time - timestamps[-1] >= self.window_seconds
        ]
        for key in expired_keys:
            del self._attempts[key]
