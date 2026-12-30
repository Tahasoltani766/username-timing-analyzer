"""
Sampler: orchestrates repeated, rate-limited measurements for a single
username (or a baseline of known-invalid usernames) and hands the raw
timing samples to the analyzer.
"""

from dataclasses import dataclass, field
from typing import Callable, List, Optional

from .config import RunConfig, TargetConfig
from .http_client import LoginClient
from .rate_limiter import RateLimiter


@dataclass
class SampleSet:
    username: str
    timings_ms: List[float] = field(default_factory=list)
    statuses: List[int] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


class AbortedError(Exception):
    """Raised when the run is aborted (e.g. server status changed, likely lockout/WAF)."""


class Sampler:
    def __init__(self, target: TargetConfig, run: RunConfig,
                 on_progress: Optional[Callable[[str, int, int], None]] = None):
        self.target = target
        self.run = run
        self.client = LoginClient(target)
        self.limiter = RateLimiter(run.min_delay, run.max_delay)
        self.on_progress = on_progress
        self._baseline_status: Optional[int] = None

    def close(self):
        self.client.close()

    def _warmup(self):
        """A few throwaway requests so the first real samples aren't skewed
        by cold connection / TLS handshake / server cold cache effects."""
        for _ in range(self.run.warmup_requests):
            self.client.attempt_login(username="__warmup_user__")
            self.limiter.wait()

    def collect(self, username: str, n_samples: int) -> SampleSet:
        sample_set = SampleSet(username=username)

        for i in range(n_samples):
            result = self.client.attempt_login(username)

            if result.error:
                sample_set.errors.append(result.error)
            else:
                sample_set.timings_ms.append(result.elapsed_ms)
                sample_set.statuses.append(result.status_code)

                if self._baseline_status is None:
                    self._baseline_status = result.status_code
                elif (
                    self.run.abort_on_status_change
                    and result.status_code != self._baseline_status
                ):
                    raise AbortedError(
                        f"HTTP status changed from {self._baseline_status} to "
                        f"{result.status_code} while testing '{username}'. "
                        "This may indicate a lockout, WAF block, or rate-limit "
                        "trigger. Aborting to avoid false data / account lockouts."
                    )

            if self.on_progress:
                self.on_progress(username, i + 1, n_samples)

            self.limiter.wait()

        return sample_set

    def run_baseline(self, known_invalid_usernames: List[str]) -> List[SampleSet]:
        """
        Build a timing baseline using usernames known (or assumed) not to exist.
        Samples are spread across several distinct fake usernames so the
        baseline isn't biased by one particular username's hashing path.
        """
        self._warmup()

        per_user = max(1, self.run.baseline_samples // max(1, len(known_invalid_usernames)))
        results = []
        for u in known_invalid_usernames:
            results.append(self.collect(u, per_user))
        return results

    def run_candidates(self, candidate_usernames: List[str]) -> List[SampleSet]:
        results = []
        for u in candidate_usernames:
            results.append(self.collect(u, self.run.samples_per_user))
        return results
