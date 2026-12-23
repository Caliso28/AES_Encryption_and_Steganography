"""Exception bases shared by configuration and cryptographic APIs."""


class CryptoError(Exception):
    """Base class for errors intentionally exposed by the crypto package.

    Callers may catch this class when all public crypto failures should be
    handled uniformly. More specific subclasses are available for validation,
    key-derivation admission, file, header, integrity, and truncation errors.
    """


class ValidationError(CryptoError):
    """An argument or configuration value is invalid.

    The value may have the wrong type, an unsafe size or range, or an
    unsupported encoded/password representation.
    """
