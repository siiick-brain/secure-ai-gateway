"""Named points in the request and ingestion paths.

Production passes a no-op. The integration suite passes a function that can block
at a named point, which is how it puts a revocation exactly between two steps.
"""

from __future__ import annotations

from collections.abc import Callable

Probe = Callable[[str], None]


def no_probe(_point: str) -> None:
    return None
