"""Finding state machine with strict transition validation (HTTP 409 on invalid)."""

from app.domain.enums import FindingStatus


class InvalidStateTransitionError(Exception):
    """Raised when a finding status transition violates the state machine."""

    def __init__(self, current: FindingStatus, target: FindingStatus) -> None:
        self.current = current
        self.target = target
        super().__init__(f"Invalid finding transition: {current.value} -> {target.value}")


ALLOWED_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.DETECTED: {
        FindingStatus.EXPLAINED,
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.EXPLAINED: {
        FindingStatus.EXPLAINED,
        FindingStatus.FIX_PROPOSED,
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.FIX_PROPOSED: {
        FindingStatus.EXPLAINED,
        FindingStatus.FIX_PROPOSED,
        FindingStatus.APPROVED,
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.APPROVED: {
        FindingStatus.VERIFIED,
        FindingStatus.EXPLAINED,
        FindingStatus.STILL_OPEN,
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.VERIFIED: {
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.STILL_OPEN: {
        FindingStatus.EXPLAINED,
        FindingStatus.FIX_PROPOSED,
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.FALSE_POSITIVE: set(),
}


def can_transition(current: FindingStatus, target: FindingStatus) -> bool:
    """Return True if transitioning from current to target is valid."""
    return target in ALLOWED_TRANSITIONS.get(current, set())


def transition_finding(current: FindingStatus, target: FindingStatus) -> FindingStatus:
    """Validate and return the next FindingStatus, or raise InvalidStateTransitionError."""
    if not can_transition(current, target):
        raise InvalidStateTransitionError(current, target)
    return target
