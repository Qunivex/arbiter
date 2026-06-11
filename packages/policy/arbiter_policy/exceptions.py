from arbiter_shared.exceptions import ArbiterError


class PolicyError(ArbiterError):
    """Base error for all policy errors."""


class PolicyNotFoundError(PolicyError):
    """No active policy bundle exists for a tenant."""


class PolicyValidationError(PolicyError):
    """Policy YAML failed schema or semantic validation."""


class PolicyEvaluationError(PolicyError):
    """Unexpected error during policy rule evaluation."""
