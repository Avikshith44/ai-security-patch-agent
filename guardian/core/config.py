"""Configuration management for Guardian."""

import os
from dataclasses import dataclass, field
from typing import Optional, List


@dataclass
class GuardianConfig:
    # Storage and paths
    db_path: str = field(
        default_factory=lambda: os.getenv("GUARDIAN_DB_PATH", "guardian.db")
    )
    workdir: str = field(
        default_factory=lambda: os.getenv("GUARDIAN_WORKDIR", "/tmp/guardian_work")
    )

    # Risk Engine Thresholds (0.0 - 100.0)
    block_threshold: float = 70.0
    review_threshold: float = 35.0

    # Scanner timeouts in seconds
    scanner_timeout: int = 120

    # LLM Settings
    primary_model: str = field(
        default_factory=lambda: os.getenv("GUARDIAN_PRIMARY_MODEL", "deepseek-chat")
    )
    fallback_model: str = field(
        default_factory=lambda: os.getenv("GUARDIAN_FALLBACK_MODEL", "gemini-1.5-pro")
    )
    deepseek_api_key: Optional[str] = field(
        default_factory=lambda: os.getenv("DEEPSEEK_API_KEY")
    )
    gemini_api_key: Optional[str] = field(
        default_factory=lambda: os.getenv("GEMINI_API_KEY")
    )
    max_tokens_budget: int = 200000
    temperature: float = 0.2

    # Docker Sandbox Settings
    docker_image: str = field(
        default_factory=lambda: os.getenv("GUARDIAN_SANDBOX_IMAGE", "python:3.9-slim")
    )
    sandbox_memory_limit: str = "512m"
    sandbox_cpu_limit: float = 1.0
    sandbox_timeout: int = 180
    allow_network_during_build: bool = False

    # Approval expiration in hours
    approval_validity_hours: int = 24


config = GuardianConfig()
