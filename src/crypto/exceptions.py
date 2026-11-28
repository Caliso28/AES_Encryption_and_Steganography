"""Exceptions raised by password, key-derivation, file, and stream operations.

All public crypto exceptions derive from :class:`CryptoError`.  Format-specific
failures derive from :class:`CryptoStreamError`, and stream header failures
derive from :class:`HeaderError`.
"""


class CryptoError(Exception):
    """Base class for errors intentionally exposed by the crypto package.

    Callers may catch this class when all public crypto failures should be
    handled uniformly. More specific subclasses are available for validation,
    key-derivation admission, file, header, integrity, and truncation errors.
    """

    pass


class ValidationError(CryptoError):
    """An argument or configuration value is invalid.

    The value may have the wrong type, an unsafe size or range, or an
    unsupported encoded/password representation.
    """

    pass


class KDFBusyError(CryptoError):
    """Key derivation could not be admitted before the queue timeout.

    Raised when process-wide Argon2id concurrency is saturated. Callers may
    retry after the timeout or reduce concurrent derivation operations.
    """

    pass


class CryptoFileError(CryptoError):
    """A file or filesystem operation could not be completed.

    This includes missing paths, unreadable or unwritable files, and I/O
    failures while reading or writing encrypted data.
    """

    pass


class CryptoStreamError(CryptoError):
    """A stream cannot be parsed or authenticated.

    This base class covers malformed headers, unsupported formats, integrity
    failures, and streams truncated before a complete final record.
    """

    pass


class HeaderError(CryptoStreamError):
    """An encrypted stream header is incomplete or not permitted.

    Typical cases are a header shorter than the format requires or Argon2id,
    chunk-size, or other parameters outside the configured security limits.
    """

    pass


class UnsupportedVersionError(HeaderError):
    """The encrypted stream uses an unsupported magic value or version.

    The stream cannot be decrypted until it is encoded using a format
    supported by this package.
    """

    pass


class IntegrityError(CryptoStreamError):
    """AES-GCM authentication failed.

    The ciphertext or associated data may have changed, or the supplied
    password may be incorrect.
    """

    pass


class TruncatedStreamError(CryptoStreamError):
    """The encrypted stream ended before a complete final record was available.

    This also covers missing data blocks and streams that do not reach a
    verifiable end-of-stream marker.
    """

    pass
