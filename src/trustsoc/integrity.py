"""Security integrity lattice and taint propagation primitives for TrustSOC.

Implements the ordered integrity lattice (L, <=):
    T0 (Untrusted Payload) < T1 (Parser-Normalized Observable)
        < T2 (EGV-Endorsed Claim) < T3 (Trusted System/Policy)
"""

from __future__ import annotations

from enum import IntEnum
from typing import Iterable


class IntegrityLevel(IntEnum):
    """Ordered integrity levels where lower numeric value indicates higher taint."""

    T0_UNTRUSTED_PAYLOAD = 0
    T1_PARSER_NORMALIZED = 1
    T2_EGV_ENDORSED = 2
    T3_TRUSTED_SYSTEM = 3

    @property
    def label(self) -> str:
        """Return compact symbolic identifier matching formal specification."""
        return {
            IntegrityLevel.T0_UNTRUSTED_PAYLOAD: "T0",
            IntegrityLevel.T1_PARSER_NORMALIZED: "T1",
            IntegrityLevel.T2_EGV_ENDORSED: "T2",
            IntegrityLevel.T3_TRUSTED_SYSTEM: "T3",
        }[self]


def join_integrity(levels: Iterable[IntegrityLevel]) -> IntegrityLevel:
    """Compute the lattice join (greatest taint / minimum integrity) over inputs.

    Args:
        levels: Non-empty iterable of IntegrityLevel values associated with inputs
            referenced by a derived claim or computation.

    Returns:
        Minimum IntegrityLevel across all referenced inputs.

    Raises:
        ValueError: If levels is empty (ungrounded derivations cannot infer trust).
    """
    collected = list(levels)
    if not collected:
        raise ValueError("Cannot compute integrity join over an empty set of inputs.")
    return IntegrityLevel(min(int(level) for level in collected))
