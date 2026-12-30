"""
Statistical analyzer.

Core idea: don't compare against a hardcoded threshold like "100ms vs 150ms".
Build an empirical baseline distribution from known-invalid usernames, then
for every candidate username decide whether its timing distribution is
*significantly* shifted (slower) compared to that baseline, using Welch's
t-test (does not assume equal variance / sample size) plus an effect-size
check (Cohen's d) to avoid flagging statistically-significant-but-tiny
differences as meaningful.
"""

import statistics
from dataclasses import dataclass
from typing import List, Optional

from .sampler import SampleSet


@dataclass
class AnalysisResult:
    username: str
    n_samples: int
    mean_ms: float
    median_ms: float
    stdev_ms: float
    baseline_mean_ms: float
    baseline_stdev_ms: float
    delta_ms: float
    z_score: float
    t_stat: float
    p_value: float
    cohens_d: float
    verdict: str  # "likely_valid_username" | "likely_invalid" | "inconclusive"
    error_count: int


def _mean_std(values: List[float]):
    if len(values) < 2:
        return (values[0] if values else 0.0), 0.0
    return statistics.mean(values), statistics.stdev(values)


def _remove_outliers(values: List[float], k: float = 3.0) -> List[float]:
    """Simple z-score based outlier removal to reduce the impact of
    random network hiccups on a handful of samples."""
    if len(values) < 4:
        return values
    mean, std = _mean_std(values)
    if std == 0:
        return values
    return [v for v in values if abs((v - mean) / std) <= k]


def _welch_t_test(sample_a: List[float], sample_b: List[float]):
    """
    Minimal, dependency-free implementation of Welch's t-test.
    Returns (t_stat, approx_p_value_two_tailed).

    Note: the p-value is computed via a normal approximation of the
    t-distribution, which is reasonably accurate for n >= ~15 per group.
    For small sample counts, treat the p-value as indicative, not exact.
    """
    mean_a, std_a = _mean_std(sample_a)
    mean_b, std_b = _mean_std(sample_b)
    n_a, n_b = len(sample_a), len(sample_b)

    if n_a < 2 or n_b < 2 or (std_a == 0 and std_b == 0):
        return 0.0, 1.0

    se = ((std_a ** 2) / n_a + (std_b ** 2) / n_b) ** 0.5
    if se == 0:
        return 0.0, 1.0

    t_stat = (mean_a - mean_b) / se

    # Normal approximation to two-tailed p-value via erf.
    import math
    p_value = math.erfc(abs(t_stat) / math.sqrt(2))

    return t_stat, p_value


def _cohens_d(sample_a: List[float], sample_b: List[float]) -> float:
    mean_a, std_a = _mean_std(sample_a)
    mean_b, std_b = _mean_std(sample_b)
    n_a, n_b = len(sample_a), len(sample_b)

    pooled_std = (((n_a - 1) * std_a ** 2 + (n_b - 1) * std_b ** 2) / max(1, (n_a + n_b - 2))) ** 0.5
    if pooled_std == 0:
        return 0.0
    return (mean_a - mean_b) / pooled_std


class TimingAnalyzer:
    def __init__(self, baseline_samples: List[SampleSet],
                 p_value_threshold: float = 0.01,
                 min_effect_size: float = 0.8,
                 z_threshold: float = 2.0):
        self.p_value_threshold = p_value_threshold
        self.min_effect_size = min_effect_size
        self.z_threshold = z_threshold

        pooled = []
        for s in baseline_samples:
            pooled.extend(_remove_outliers(s.timings_ms))

        if len(pooled) < 2:
            raise ValueError("Not enough baseline samples to build a distribution")

        self.baseline_raw = pooled
        self.baseline_mean, self.baseline_std = _mean_std(pooled)

    def analyze(self, sample: SampleSet) -> AnalysisResult:
        cleaned = _remove_outliers(sample.timings_ms)
        mean, std = _mean_std(cleaned)
        median = statistics.median(cleaned) if cleaned else 0.0

        delta = mean - self.baseline_mean
        z = (delta / self.baseline_std) if self.baseline_std > 0 else 0.0

        t_stat, p_value = _welch_t_test(cleaned, self.baseline_raw)
        d = _cohens_d(cleaned, self.baseline_raw)

        is_significant = (
            p_value < self.p_value_threshold
            and d >= self.min_effect_size
            and z >= self.z_threshold
            and delta > 0  # slower than baseline -> candidate for "valid username"
        )

        if not cleaned:
            verdict = "inconclusive"
        elif is_significant:
            verdict = "likely_valid_username"
        elif z < 0.5 and p_value > 0.2:
            verdict = "likely_invalid"
        else:
            verdict = "inconclusive"

        return AnalysisResult(
            username=sample.username,
            n_samples=len(cleaned),
            mean_ms=mean,
            median_ms=median,
            stdev_ms=std,
            baseline_mean_ms=self.baseline_mean,
            baseline_stdev_ms=self.baseline_std,
            delta_ms=delta,
            z_score=z,
            t_stat=t_stat,
            p_value=p_value,
            cohens_d=d,
            verdict=verdict,
            error_count=len(sample.errors),
        )
