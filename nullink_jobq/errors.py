class OrchError(Exception):
    code = "error"

    def __init__(self, message="", code=None):
        super().__init__(message)
        if code:
            self.code = code


class ValidationError(OrchError):
    code = "validation"


class AuthError(OrchError):
    """Unauthenticated: bad signature, unknown/revoked sender, stale timestamp, replay."""
    code = "auth"


class PermissionDenied(OrchError):
    """Authenticated but not allowed to do this."""
    code = "permission_denied"


class ConflictError(OrchError):
    """Optimistic-concurrency failure: the revision/version moved."""
    code = "conflict"


class InvalidTransition(OrchError):
    code = "invalid_transition"


class LeaseError(OrchError):
    code = "lease"
