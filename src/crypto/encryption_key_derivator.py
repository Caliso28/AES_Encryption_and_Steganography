"""Derive a final encryption key from a password and an optional key file."""

from typing import Protocol

from authentification.key_file import KeyFile
from config import AES_KEY_SIZE, SALT_SIZE

from .exceptions import ValidationError
from .key_derivator import KeyDerivator
from .password_derivator import PasswordDerivator

_SECRET_SIZE = AES_KEY_SIZE


class _PasswordDerivatorLike(Protocol):
    @property
    def length(self) -> int: ...

    def derive(self, password: bytes, salt: bytes) -> bytes: ...


class _KeyDerivatorLike(Protocol):
    def derive(
        self, password_secret: bytes, key_file_secret: bytes, salt: bytes
    ) -> bytes: ...


def _validate_password_derivator(derivator: object) -> None:
    length = getattr(derivator, "length", None)
    if (
        not callable(getattr(derivator, "derive", None))
        or isinstance(length, bool)
        or not isinstance(length, int)
        or length != _SECRET_SIZE
    ):
        raise ValidationError(
            "The password derivator must produce exactly 32-byte secrets."
        )


def _validate_key_derivator(derivator: object) -> None:
    if not callable(getattr(derivator, "derive", None)):
        raise ValidationError("The key derivator must provide derive().")


class EncryptionKeyDerivator:
    """Derive a 32-byte encryption key without retaining secrets in its state.

    A password-derived secret is returned directly when no key file is
    supplied. If a key file is supplied, its secret is combined with the
    password-derived secret using the configured key derivator. This class
    does not directly retain derived secrets or the final key; its injected
    dependencies may retain their own data.
    """

    __slots__ = ("_key_derivator", "_password_derivator")

    def __init__(
        self,
        password_derivator: _PasswordDerivatorLike | None = None,
        key_derivator: _KeyDerivatorLike | None = None,
    ) -> None:
        """Create the derivator, constructing either missing dependency.

        Raises:
            ValidationError: If a supplied dependency has an invalid
                interface or the password derivator does not produce
                32-byte secrets.
        """
        if password_derivator is None:
            password_derivator = PasswordDerivator(length=_SECRET_SIZE)
        if key_derivator is None:
            key_derivator = KeyDerivator()

        _validate_password_derivator(password_derivator)
        _validate_key_derivator(key_derivator)
        self._password_derivator = password_derivator
        self._key_derivator = key_derivator

    @property
    def password_derivator(self) -> _PasswordDerivatorLike:
        return self._password_derivator

    @property
    def key_derivator(self) -> _KeyDerivatorLike:
        return self._key_derivator

    def derive(
        self,
        password: bytes,
        salt: bytes,
        *,
        key_file: KeyFile | None = None,
        password_derivator: _PasswordDerivatorLike | None = None,
    ) -> bytes:
        """Derive an encryption key from a password, salt, and optional file.

        Args:
            password: Non-empty password bytes prepared by the calling API.
            salt: Exactly ``SALT_SIZE`` bytes.
            key_file: Optional open key-file object.
            password_derivator: Optional per-call Argon2id implementation.
                It does not replace the instance's configured dependency.

        Returns:
            Exactly 32 bytes suitable for AES-256.

        Raises:
            ValidationError: If an input, dependency, derived secret, or
                final key has an invalid type or length.
            KDFBusyError: If the process-wide key-derivation semaphore times
                out. Exceptions from the configured derivators propagate
                unchanged.
            KeyFileStateError: If the supplied key file is closed.
        """
        if not isinstance(salt, bytes):
            raise ValidationError("salt must be bytes.")
        if len(salt) != SALT_SIZE:
            raise ValidationError(f"salt must be exactly {SALT_SIZE} bytes.")

        if not isinstance(password, bytes):
            raise ValidationError("password must be bytes.")
        if not password:
            raise ValidationError("The password must not be empty.")

        if password_derivator is None:
            derivator = self.password_derivator
        else:
            derivator = password_derivator
        _validate_password_derivator(derivator)

        key_file_secret = None
        if key_file is not None:
            if not callable(getattr(key_file, "_get_secret", None)):
                raise ValidationError("key_file must provide _get_secret().")
            key_file_secret = key_file._get_secret()
            if (
                not isinstance(key_file_secret, bytes)
                or len(key_file_secret) != _SECRET_SIZE
            ):
                raise ValidationError(
                    "The key file must provide exactly 32 bytes."
                )

        password_secret = derivator.derive(password, salt)
        if (
            not isinstance(password_secret, bytes)
            or len(password_secret) != _SECRET_SIZE
        ):
            raise ValidationError(
                "The password derivator must return exactly 32 bytes."
            )

        if key_file_secret is None:
            return password_secret

        key = self.key_derivator.derive(
            password_secret, key_file_secret, salt
        )
        if not isinstance(key, bytes) or len(key) != _SECRET_SIZE:
            raise ValidationError(
                "The key derivator must return exactly 32 bytes."
            )
        return key
