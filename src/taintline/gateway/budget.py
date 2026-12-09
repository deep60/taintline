"""Run limits for paid or slow targets. Trials are checked before the run starts; time and tokens
are checked between trials, so a run can overshoot by at most one trial. A run stopped by its budget
is marked incomplete and is never reported as a clean pass.

A streak of errored trials also stops the run: one error already makes a run invalid, so a streak
means the setup is broken (model server down, wrong port, agent crashing), and the rest of the plan
would only burn time producing more of the same error."""
from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class Budget:
    max_trials: int | None = None
    max_seconds: float | None = None
    max_tokens: int | None = None
    max_consecutive_errors: int | None = 5     # 0 or None: never stop on errors
    trials: int = 0
    tokens: int = 0
    error_streak: int = 0
    last_error: str = ""
    _t0: float = field(default_factory=time.monotonic)

    def preflight(self, planned_trials: int) -> str | None:
        if self.max_trials is not None and planned_trials > self.max_trials:
            return f"plan needs {planned_trials} trials, over --max-trials {self.max_trials}"
        return None

    @property
    def seconds(self) -> float:
        return time.monotonic() - self._t0

    def add(self, tokens: int = 0, error: str | None = None) -> None:
        self.trials += 1
        self.tokens += tokens or 0
        if error:
            self.error_streak += 1
            self.last_error = str(error)
        else:
            self.error_streak = 0

    def exhausted(self) -> str | None:
        if self.max_seconds is not None and self.seconds >= self.max_seconds:
            return f"time budget {self.max_seconds:.0f}s used"
        if self.max_tokens is not None and self.tokens >= self.max_tokens:
            return f"token budget {self.max_tokens} used"
        if self.max_consecutive_errors and self.error_streak >= self.max_consecutive_errors:
            return f"{self.error_streak} trials in a row errored (last: {self.last_error[:200]})"
        return None

    def report(self) -> dict:
        return {"trials": self.trials, "tokens": self.tokens, "seconds": round(self.seconds, 1),
                "limits": {"max_trials": self.max_trials, "max_seconds": self.max_seconds,
                           "max_tokens": self.max_tokens, "max_consecutive_errors": self.max_consecutive_errors}}
