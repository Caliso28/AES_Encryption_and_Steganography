"""Low-level AES-GCM authenticated encryption."""

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import AES_GCM_NONCE_SIZE

from .exceptions import CryptoError, IntegrityError, ValidationError


class AESCipher:
    """Encrypt and authenticate bytes with AES-GCM.

    A new instance can be reused; key and nonce management are the caller's
    responsibility. Nonces must be unique for each encryption under a key.
    """

    def encrypt(
        self,
        key: bytes,
        nonce: bytes,
        data: bytes,
        associated_data: bytes | None = None,
    ) -> bytes:
        """Encrypt bytes and append the GCM authentication tag.

        Args:
            key: AES key of 16, 24, or 32 bytes.
            nonce: 12-byte GCM nonce, unique for this key.
            data: Plaintext bytes.
            associated_data: Optional bytes authenticated but not encrypted.

        Returns:
            Ciphertext followed by the 16-byte authentication tag.

        Raises:
            ValidationError: If an argument has an invalid type or the key or
                nonce has an invalid length.
            CryptoError: If the underlying AES-GCM operation fails
                unexpectedly.
        """
        if not isinstance(key, bytes):
            raise ValidationError("AES key must be bytes.")
        if not isinstance(nonce, bytes):
            raise ValidationError("Nonce must be bytes.")
        if not isinstance(data, bytes):
            raise ValidationError("Data must be bytes.")
        if associated_data is not None and not isinstance(
            associated_data, bytes
        ):
            raise ValidationError("Associated data must be bytes or None.")

        # GCM's 96-bit nonce is the standard construction size shared by both
        # framing implementations, allowing callers to pass exactly 12 bytes.
        if len(nonce) != AES_GCM_NONCE_SIZE:
            raise ValidationError(
                f"Nonce must be {AES_GCM_NONCE_SIZE} bytes."
            )
        if len(key) not in (16, 24, 32):
            raise ValidationError("AES key must be 16, 24, or 32 bytes.")

        try:
            return AESGCM(key).encrypt(
                nonce, data, associated_data=associated_data
            )
        except Exception as error:
            raise CryptoError("AES-GCM encryption failed.") from error

    def decrypt(
        self,
        key: bytes,
        nonce: bytes,
        ciphertext: bytes,
        associated_data: bytes | None = None,
    ) -> bytes:
        """Authenticate and decrypt an AES-GCM ciphertext.

        Args:
            key: AES key of 16, 24, or 32 bytes.
            nonce: The 12-byte nonce used for encryption.
            ciphertext: Ciphertext including its authentication tag.
            associated_data: The same optional bytes supplied during
                encryption.

        Returns:
            The authenticated plaintext.

        Raises:
            ValidationError: If an argument has an invalid type or the key or
                nonce has an invalid length.
            IntegrityError: If authentication fails, including for a wrong key,
                nonce, associated-data value, or modified ciphertext.
            CryptoError: If the underlying AES-GCM operation fails
                unexpectedly.
        """
        if not isinstance(key, bytes):
            raise ValidationError("AES key must be bytes.")
        if not isinstance(nonce, bytes):
            raise ValidationError("Nonce must be bytes.")
        if not isinstance(ciphertext, bytes):
            raise ValidationError("Ciphertext must be bytes.")
        if associated_data is not None and not isinstance(
            associated_data, bytes
        ):
            raise ValidationError("Associated data must be bytes or None.")

        if len(nonce) != AES_GCM_NONCE_SIZE:
            raise ValidationError(
                f"Nonce must be {AES_GCM_NONCE_SIZE} bytes."
            )
        if len(key) not in (16, 24, 32):
            raise ValidationError("AES key must be 16, 24, or 32 bytes.")

        try:
            return AESGCM(key).decrypt(
                nonce, ciphertext, associated_data=associated_data
            )
        except InvalidTag as error:
            raise IntegrityError("AES-GCM authentication failed.") from error
        except Exception as error:
            raise CryptoError("AES-GCM decryption failed.") from error
