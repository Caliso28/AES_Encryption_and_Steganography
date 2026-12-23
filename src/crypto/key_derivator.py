"""Derive an AES-256 key from a password-derived secret and a key-file secret."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config import AES_KEY_SIZE, SALT_SIZE

from .exceptions import ValidationError

_SECRET_SIZE = AES_KEY_SIZE
_KEY_SIZE = AES_KEY_SIZE
_HKDF_INFO = b"CRP1-AES-256-GCM-KEYFILE"


class KeyDerivator:
    """Combine two 32-byte secrets into a 32-byte AES key with HKDF-SHA-256.

    The password-derived secret is concatenated before the key-file secret to
    form HKDF's input keying material. The 16-byte encryption salt is reused
    as HKDF's salt. This instance stores no key material or other state.
    """

    __slots__ = ()

    def derive(
        self,
        password_secret: bytes,
        key_file_secret: bytes,
        salt: bytes,
    ) -> bytes:
        """Derive a key from the password and key-file secrets.

        Args:
            password_secret: The 32-byte secret derived from the password.
            key_file_secret: The 32-byte secret loaded from the key file.
            salt: The 16-byte salt already used by the encrypted format.

        Returns:
            Exactly 32 bytes suitable for AES-256-GCM.

        Raises:
            ValidationError: If either secret is not exactly 32 bytes, or if
                the salt is not exactly 16 bytes.
        """
        for name, value in (
            ("password_secret", password_secret),
            ("key_file_secret", key_file_secret),
        ):
            if not isinstance(value, bytes):
                raise ValidationError(f"{name} must be bytes.")
            if len(value) != _SECRET_SIZE:
                raise ValidationError(
                    f"{name} must be exactly {_SECRET_SIZE} bytes."
                )

        if not isinstance(salt, bytes):
            raise ValidationError("salt must be bytes.")
        if len(salt) != SALT_SIZE:
            raise ValidationError(f"salt must be exactly {SALT_SIZE} bytes.")

        return HKDF(
            algorithm=hashes.SHA256(),
            length=_KEY_SIZE,
            salt=salt,
            info=_HKDF_INFO,
        ).derive(password_secret + key_file_secret)
