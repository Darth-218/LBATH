from __future__ import annotations

import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Budget:
    max_tool_retries: int = 2
    max_model_retries: int = 3
    max_retrieval_retries: int = 2
    max_validation_retries: int = 2
    max_episode_retries: int = 6
    max_replans: int = 2
    max_critic_calls: int = 2
    max_reflection_calls: int = 2
    backoff_base_s: float = 0.25
    backoff_cap_s: float = 4.0


class RetryPolicy:
    def __init__(self, budget: Budget, seed: int, *, sleep=None):
        self.budget = budget
        self._rng = random.Random(seed)
        self._sleep = sleep or (lambda _s: None)
        self.retries = 0

    def can_retry(self, domain: str, attempt: int, err) -> bool:
        if not getattr(err, "retryable", False):
            return False
        if self.retries >= self.budget.max_episode_retries:
            return False
        limits = {
            "tool": self.budget.max_tool_retries,
            "model": self.budget.max_model_retries,
            "retrieval": self.budget.max_retrieval_retries,
            "validation": self.budget.max_validation_retries,
        }
        limit = limits.get(domain, 0)
        return attempt < limit

    def backoff(self, attempt: int) -> float:
        delay = min(self.budget.backoff_cap_s, self.budget.backoff_base_s * (2 ** max(0, attempt - 1)))
        # deterministic jitter in [0, delay/2)
        jitter = self._rng.random() * (delay / 2.0) if delay else 0.0
        total = delay + jitter
        self._sleep(total)
        self.retries += 1
        return total
