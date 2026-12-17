"""Exception hierarchy for pycbom."""

from __future__ import annotations


class PycbomError(Exception):
    """Base class for all pycbom errors."""


class ConfigError(PycbomError):
    """Invalid ScanConfig or CLI configuration."""


class ScanError(PycbomError):
    """A scan could not be performed."""


class ValidationError(PycbomError):
    """A CBOM failed schema or internal invariant validation."""

    def __init__(self, message: str, issues: list[str] | None = None):
        super().__init__(message)
        self.issues = issues or []


class UnsupportedFormatError(PycbomError):
    """An input BOM or document uses an unsupported format/version."""
