"""Exceptions for authentication and key-management operations."""


class AuthenticationError(Exception):
    """Base class for errors raised by the authentication package."""


class KeyFileValidationError(AuthenticationError):
    """A key value or key-file representation is invalid."""


class KeyFileStateError(AuthenticationError):
    """A key-file object was used in an invalid lifecycle state."""


class KeyFileAlreadyExistsError(AuthenticationError):
    """A key file could not be generated because its destination exists."""


class KeyFileIOError(AuthenticationError):
    """A key-file filesystem operation failed."""