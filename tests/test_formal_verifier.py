"""Tests for the exhaustive finite-state formal model checker."""

from trustsoc.formal_verifier import (
    run_formal_invariant_suite,
    verify_invariant_3_policy_soundness,
    verify_lattice_axioms,
)


def test_formal_invariant_suite_proves_all_invariants() -> None:
    cert = run_formal_invariant_suite()
    assert cert.all_invariants_hold is True
    assert cert.total_states_checked >= 2300
    for chk in cert.checks:
        assert chk.passed is True
        assert chk.counterexamples == ()


def test_lattice_and_exhaustive_policy_state_counts() -> None:
    lat = verify_lattice_axioms()
    assert lat.passed is True
    assert lat.states_checked == 84

    pol = verify_invariant_3_policy_soundness()
    assert pol.passed is True
    assert pol.states_checked == 3 * 12 * 4 * 4 * 2 * 2
