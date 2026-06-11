class ArbiterError(Exception):
    pass


class TenantNotFoundError(ArbiterError):
    pass


class TenantInactiveError(ArbiterError):
    pass


class InvalidApiKeyError(ArbiterError):
    pass


class PolicyNotFoundError(ArbiterError):
    pass


class ApprovalError(ArbiterError):
    pass
