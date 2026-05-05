from arbiter_shared.exceptions import ArbiterError


class TenancyError(ArbiterError):
    """Base error for tenancy operations."""


class DuplicateTenantError(TenancyError):
    """Raised when a tenant with the same name already exists."""


class ApiKeyGenerationError(TenancyError):
    """Raised when API key generation fails."""
