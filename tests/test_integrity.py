"""Unit tests for the TrustSOC security integrity lattice."""

import pytest

from trustsoc.integrity import IntegrityLevel, join_integrity


def test_lattice_ordering_and_labels() -> None:
    assert IntegrityLevel.T0_UNTRUSTED_PAYLOAD < IntegrityLevel.T1_PARSER_NORMALIZED
    assert IntegrityLevel.T1_PARSER_NORMALIZED < IntegrityLevel.T2_EGV_ENDORSED
    assert IntegrityLevel.T2_EGV_ENDORSED < IntegrityLevel.T3_TRUSTED_SYSTEM

    assert IntegrityLevel.T0_UNTRUSTED_PAYLOAD.label == "T0"
    assert IntegrityLevel.T1_PARSER_NORMALIZED.label == "T1"
    assert IntegrityLevel.T2_EGV_ENDORSED.label == "T2"
    assert IntegrityLevel.T3_TRUSTED_SYSTEM.label == "T3"


def test_join_returns_minimum_integrity() -> None:
    assert (
        join_integrity(
            [IntegrityLevel.T3_TRUSTED_SYSTEM, IntegrityLevel.T1_PARSER_NORMALIZED]
        )
        == IntegrityLevel.T1_PARSER_NORMALIZED
    )
    assert (
        join_integrity(
            [
                IntegrityLevel.T2_EGV_ENDORSED,
                IntegrityLevel.T1_PARSER_NORMALIZED,
                IntegrityLevel.T0_UNTRUSTED_PAYLOAD,
            ]
        )
        == IntegrityLevel.T0_UNTRUSTED_PAYLOAD
    )


def test_join_rejects_empty_inputs() -> None:
    with pytest.raises(ValueError, match="empty"):
        join_integrity([])
