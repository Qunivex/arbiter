from arbiter_shared.exceptions import ArbiterError


class CoreError(ArbiterError):
    """Base error for core pipeline operations."""


class ModuleNotFoundError(CoreError):
    """Raised when a module_id is not registered."""


class PipelineError(CoreError):
    """Raised for unrecoverable pipeline errors."""
