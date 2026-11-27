"""Base interface for security and SBOM scanners."""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Tuple
from guardian.core.models import Finding, SBOMReport, ScannerStatus


class BaseScanner(ABC):
    """Abstract interface for all security scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the scanner."""
        pass

    @abstractmethod
    def is_available(self) -> bool:
        """Check if native CLI tool is available in environment."""
        pass

    @abstractmethod
    def get_version(self) -> str:
        """Return the installed version of the scanner or fallback version."""
        pass

    @abstractmethod
    def scan(self, repo_path: Path) -> Tuple[List[Finding], List[SBOMReport]]:
        """Executes scan and returns unified findings and SBOM reports."""
        pass
