from arbiter_shared.exceptions import ArbiterError


class AuditError(ArbiterError):
    """Base error for audit operations."""


class AuditWriterNotStartedError(AuditError):
    """Raised when write_async is called before start()."""
