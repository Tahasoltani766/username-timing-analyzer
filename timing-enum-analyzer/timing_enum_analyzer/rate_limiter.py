"""
Rate limiting & jitter control.

Timing side-channel analysis is extremely sensitive to noise: server load,
WAF throttling, and network jitter can all corrupt the measurement. This
module adds randomized delay between requests, both to reduce the odds of
triggering lockout/WAF defenses and to avoid bursts that distort timing.
"""

import random
import time


class RateLimiter:
    def __init__(self, min_delay: float = 0.3, max_delay: float = 0.9):
        if min_delay < 0 or max_delay < min_delay:
            raise ValueError("Invalid delay range")
        self.min_delay = min_delay
        self.max_delay = max_delay

    def wait(self) -> None:
        """Sleep for a random duration within the configured range."""
        time.sleep(random.uniform(self.min_delay, self.max_delay))
