from arbiter_shared.exceptions import ArbiterError


class TenancyError(ArbiterError):
    pass


class TenantNotFoundError(TenancyError):
    pass


class TenantInactiveError(TenancyError):
    pass


class InvalidApiKeyError(TenancyError):
    pass
