"""Plan state machine. MVP path only; the external-execution states are intentionally absent."""

PLAN_TRANSITIONS: dict[str, set[str]] = {
    "DRAFT": {"VALIDATED", "INVALID", "DENIED", "CANCELLED"},
    "VALIDATED": {"SIMULATED", "DENIED", "EXPIRED", "FAILED", "CANCELLED"},
    "SIMULATED": {"REVIEW_REQUIRED", "FAILED", "EXPIRED", "CANCELLED"},
    "REVIEW_REQUIRED": {"APPROVED", "REJECTED", "DENIED", "EXPIRED", "CANCELLED", "INVALID"},
    "APPROVED": {"VERIFIED_SIMULATION", "FAILED"},
    # Terminal states
    "VERIFIED_SIMULATION": set(), "REJECTED": set(), "INVALID": set(), "EXPIRED": set(),
    "DENIED": set(), "FAILED": set(), "CANCELLED": set(),
}

# States that would exist only if a separately reviewed external connector were enabled.
FUTURE_EXECUTION_STATES = ("EXECUTING", "VERIFYING", "SUCCEEDED", "ROLLBACK_REQUIRED", "ROLLED_BACK")


class InvalidTransition(Exception):
    pass


def assert_transition(current: str, new: str) -> None:
    if new in FUTURE_EXECUTION_STATES:
        raise InvalidTransition(f"{new} is not available: external execution is not implemented")
    if new not in PLAN_TRANSITIONS.get(current, set()):
        raise InvalidTransition(f"plan cannot move from {current} to {new}")
