class ArbiterError(Exception):
    """Base error for all Arbiter exceptions."""


class TenantNotFoundError(ArbiterError):
    """Raised when a tenant cannot be resolved."""


class TenantInactiveError(ArbiterError):
    """Raised when a tenant exists but is not active."""


class InvalidApiKeyError(ArbiterError):
    """Raised when API key validation fails."""


class PolicyNotFoundError(ArbiterError):
    """Raised when no active policy bundle exists for a tenant."""


class ModuleError(ArbiterError):
    """Raised when a module encounters an unrecoverable error."""


class CircuitOpenError(ArbiterError):
    """Raised when a circuit breaker is open and the call is rejected."""
