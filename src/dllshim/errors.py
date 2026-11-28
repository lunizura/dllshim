from __future__ import annotations


class DllShimError(Exception):
    """Base exception for all dllshim errors."""


class PeFormatError(DllShimError):
    """Raised when a PE binary is malformed, unsupported, or lacks an export directory."""


class ShimValidationError(DllShimError):
    """Raised when a ShimSpec or configuration fails validation."""
