"""
Configuration objects shared across the tool.
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class TargetConfig:
    """Describes the login endpoint under test."""

    url: str
    method: str = "POST"
    username_field: str = "username"
    password_field: str = "password"
    fixed_password: str = "Th1sIsN0tARealPassword!23"
    extra_fields: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    proxy: Optional[str] = None
    verify_tls: bool = True
    timeout: float = 10.0

    # Optional: some login forms require a CSRF token fetched from a GET
    # request first. If set, the tool will GET this URL before every
    # login attempt and try to extract a token via csrf_regex.
    csrf_url: Optional[str] = None
    csrf_field: Optional[str] = None
    csrf_regex: Optional[str] = None


@dataclass
class RunConfig:
    """Describes how the test campaign should be executed."""

    samples_per_user: int = 20
    baseline_samples: int = 30
    concurrency: int = 1
    min_delay: float = 0.3
    max_delay: float = 0.9
    warmup_requests: int = 3
    confidence_z: float = 2.0  # how many std-devs above baseline counts as "valid user"
    abort_on_status_change: bool = True
    output_format: str = "table"  # table | json | csv
    output_file: Optional[str] = None
