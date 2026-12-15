"""Unit tests for the Finding state machine (docs/06_DATA_MODEL.md)."""

import pytest
from app.domain.enums import FindingStatus
from app.domain.state_machine import (
    InvalidStateTransitionError,
    can_transition,
    transition_finding,
)


def test_happy_path_transitions() -> None:
    """Standard lifecycle detected -> explained -> fix_proposed -> approved -> verified."""
    s = FindingStatus.DETECTED
    s = transition_finding(s, FindingStatus.EXPLAINED)
    s = transition_finding(s, FindingStatus.FIX_PROPOSED)
    s = transition_finding(s, FindingStatus.APPROVED)
    s = transition_finding(s, FindingStatus.VERIFIED)
    assert s == FindingStatus.VERIFIED


def test_still_open_loops_back_to_explained() -> None:
    """Failed verification loops back from approved -> explained."""
    s = transition_finding(FindingStatus.APPROVED, FindingStatus.EXPLAINED)
    assert s == FindingStatus.EXPLAINED
    assert can_transition(FindingStatus.FIX_PROPOSED, FindingStatus.EXPLAINED)


def test_false_positive_allowed_from_any_active_state() -> None:
    """Any non-terminal state can mark false positive."""
    for state in (
        FindingStatus.DETECTED,
        FindingStatus.EXPLAINED,
        FindingStatus.FIX_PROPOSED,
        FindingStatus.APPROVED,
        FindingStatus.VERIFIED,
    ):
        assert can_transition(state, FindingStatus.FALSE_POSITIVE)


def test_invalid_transitions_raise() -> None:
    """Skipping stages or moving out of false_positive raises InvalidStateTransitionError."""
    with pytest.raises(InvalidStateTransitionError):
        transition_finding(FindingStatus.DETECTED, FindingStatus.VERIFIED)
    with pytest.raises(InvalidStateTransitionError):
        transition_finding(FindingStatus.DETECTED, FindingStatus.APPROVED)
    with pytest.raises(InvalidStateTransitionError):
        transition_finding(FindingStatus.FALSE_POSITIVE, FindingStatus.EXPLAINED)
