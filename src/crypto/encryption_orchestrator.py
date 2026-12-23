"""Password-based encryption for in-memory byte strings."""

import base64
import binascii
import json
import os
import secrets
from typing import Protocol, cast, overload, runtime_checkable

from authentification.exceptions import AuthenticationError
from authentification.key_file import KeyFile
from config import (
    AES_GCM_NONCE_SIZE,
    AES_KEY_SIZE,
    MAX_KDF_MEMORY_COST,
    MAX_KDF_PARALLELISM,
    MAX_KDF_TIME_COST,
    Crypto,
    KDFProfile,
    KeyFileConfig,
    SALT_SIZE,
)

from .aes_cipher import AESCipher
from .encryption_key_derivator import EncryptionKeyDerivator
from .exceptions import (
    CryptoError,
    IntegrityError,
    UnsupportedVersionError,
    ValidationError,
)
from .password_derivator import PasswordDerivator
from .password_utils import prepare_password

_FORMAT_VERSION = 1
_ALGORITHM = "AES-GCM"
_KDF_ALGORITHM = "Argon2id"
_PASSWORD_ENCODING = "UTF-8"
_PASSWORD_NORMALIZATION = "NFC"


@runtime_checkable
class _PasswordDerivatorLike(Protocol):
    @property
    def length(self) -> int: ...

    @property
    def memory_cost(self) -> int: ...

    @property
    def time_cost(self) -> int: ...

    @property
    def parallelism(self) -> int: ...

    @property
    def profile(self) -> KDFProfile: ...

    def derive(self, password: bytes, salt: bytes) -> bytes: ...


def _validate_password_derivator(
    derivator: object,
) -> _PasswordDerivatorLike:
    if not isinstance(derivator, _PasswordDerivatorLike):
        raise ValidationError(
            "The password derivator must provide metadata properties "
            "and derive()."
        )
    if not callable(derivator.derive):
        raise ValidationError(
            "The password derivator must provide callable derive()."
        )

    parameters = {
        "length": derivator.length,
        "memory_cost": derivator.memory_cost,
        "time_cost": derivator.time_cost,
        "parallelism": derivator.parallelism,
    }
    profile = derivator.profile
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value <= 0
        for value in parameters.values()
    ):
        raise ValidationError(
            "The password derivator must provide positive integer "
            "Argon2id parameters."
        )
    if parameters["length"] != AES_KEY_SIZE:
        raise ValidationError(
            f"The password derivator must produce exactly {AES_KEY_SIZE}-byte keys."
        )
    if not isinstance(profile, KDFProfile):
        raise ValidationError(
            "The password derivator must provide a valid KDF profile."
        )
    if (
        parameters["memory_cost"] > MAX_KDF_MEMORY_COST
        or parameters["time_cost"] > MAX_KDF_TIME_COST
        or parameters["parallelism"] > MAX_KDF_PARALLELISM
        or parameters["memory_cost"] < 8 * parameters["parallelism"]
    ):
        raise ValidationError(
            "The password derivator parameters exceed permitted limits."
        )
    if profile is not KDFProfile.TEST and (
        parameters["memory_cost"] < 64 * 1024
        or parameters["time_cost"] < 3
        or parameters["parallelism"] < 4
    ):
        raise ValidationError(
            "The password derivator parameters are below the production minimums."
        )
    return derivator


class _KeyFileUnset:
    pass


_KEY_FILE_UNSET = _KeyFileUnset()
_DATA_FIELDS = ("salt", "nonce", "ciphertext")
_VERSIONED_FIELDS = (
    "version",
    "algorithm",
    "kdf",
    "password_encoding",
    "password_normalization",
    "requires_key_file",
    *_DATA_FIELDS,
)


class EncryptionOrchestrator:
    """Combine password encoding, Argon2id, and AES-GCM for byte payloads.

    The returned mapping contains versioned algorithm and Argon2id metadata,
    plus Base64-encoded ``salt``, ``nonce``, and ``ciphertext`` fields.
    Passwords are normalized to NFC before UTF-8 encoding. Keep the
    configuration of injected derivators immutable for the lifetime of this
    orchestrator; their parameters are validated at construction and used for
    key derivation and recorded metadata.
    """

    __slots__ = (
        "_key_derivator",
        "_password_derivator",
        "_aes_cipher",
        "_config",
    )

    def __init__(
        self,
        key_derivator: EncryptionKeyDerivator,
        aes_cipher: AESCipher,
        *,
        config: Crypto | None = None,
    ):
        """Create an orchestrator using the supplied derivator and cipher.

        Args:
            key_derivator: Component used to derive a final AES-256 key.
                Keep its derivator configuration unchanged after injection.
            aes_cipher: Component used for AES-GCM encryption and decryption.
            config: Instance configuration used to resolve the default
                key-file path. Defaults to a fresh ``Crypto`` configuration.

        Raises:
            ValidationError: If a dependency has an invalid interface, or
                the password derivator's Argon2id parameters are invalid.
        """
        if not callable(getattr(key_derivator, "derive", None)):
            raise ValidationError(
                "The encryption key derivator must provide derive()."
            )
        password_derivator = _validate_password_derivator(
            getattr(key_derivator, "password_derivator", None)
        )
        if (
            not callable(getattr(aes_cipher, "encrypt", None))
            or not callable(getattr(aes_cipher, "decrypt", None))
        ):
            raise ValidationError(
                "The AES cipher must provide callable encrypt() and decrypt()."
            )
        if config is not None and not isinstance(config, Crypto):
            raise ValidationError("Invalid configuration object.")
        self._key_derivator = key_derivator
        # Retain the underlying password derivator for Argon2id metadata and
        # temporary per-record derivators. No key or secret is stored here.
        self._password_derivator = password_derivator
        self._aes_cipher = aes_cipher
        self._config = config if config is not None else Crypto()

    @property
    def key_derivator(self) -> EncryptionKeyDerivator:
        return self._key_derivator

    @property
    def password_derivator(self) -> _PasswordDerivatorLike:
        return self._password_derivator

    @property
    def aes_cipher(self) -> AESCipher:
        return self._aes_cipher

    @overload
    def encrypt(self, password: str, data: bytes) -> dict: ...

    @overload
    def encrypt(
        self, password: str, data: bytes, key_file: KeyFile | None
    ) -> dict: ...

    def encrypt(
        self,
        password: str,
        data: bytes,
        key_file: KeyFile | None | _KeyFileUnset = _KEY_FILE_UNSET,
    ) -> dict:
        """Encrypt bytes and return a versioned mapping of encoded components.

        A fresh random salt and nonce are generated for every call.
        Passwords are normalized to Unicode NFC before UTF-8 encoding.

        Args:
            password: Password normalized to NFC and encoded as UTF-8.
            data: Plaintext bytes.
            key_file: Open key-file object to combine with the password, or
                ``None`` to explicitly disable the configured key file. If
                omitted, the configured key file is loaded when enabled.

        Returns:
            A versioned mapping containing algorithm/KDF metadata and Base64
            string values for ``salt``, ``nonce``, and ``ciphertext``.

        Raises:
            ValidationError: If the password or payload is invalid, or an
                unexpected validation/encryption failure occurs.
        """
        try:
            password_bytes = prepare_password(password)
            if not password_bytes:
                raise ValidationError("The password must not be empty.")
            if not isinstance(data, bytes):
                raise ValidationError("Data to encrypt must be the byte type.")

            resolved_key_file, owned_key_file = self._resolve_key_file(key_file)
            try:
                requires_key_file = resolved_key_file is not None
                metadata = self._metadata(requires_key_file)
                salt = secrets.token_bytes(SALT_SIZE)
                key = self.key_derivator.derive(
                    password_bytes,
                    salt,
                    key_file=resolved_key_file,
                )
                nonce = secrets.token_bytes(AES_GCM_NONCE_SIZE)

                ciphertext = self.aes_cipher.encrypt(
                    key,
                    nonce,
                    data,
                    associated_data=self._associated_data(metadata),
                )
                return {
                    **metadata,
                    "salt": base64.b64encode(salt).decode("utf-8"),
                    "nonce": base64.b64encode(nonce).decode("utf-8"),
                    "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
                }
            finally:
                if owned_key_file and resolved_key_file is not None:
                    resolved_key_file.close()
        except AuthenticationError:
            raise
        except CryptoError:
            raise
        except Exception as e:
            raise ValidationError(
                "Failure to validate or encrypt the data."
            ) from e

    @overload
    def decrypt(
        self, password: str, encrypted_data: dict
    ) -> bytes: ...

    @overload
    def decrypt(
        self,
        password: str,
        encrypted_data: dict,
        key_file: KeyFile | None,
    ) -> bytes: ...

    def decrypt(
        self,
        password: str,
        encrypted_data: dict,
        key_file: KeyFile | None | _KeyFileUnset = _KEY_FILE_UNSET,
    ) -> bytes:
        """Decode, authenticate, and decrypt an encrypted payload.

        Args:
            password: Password used to encrypt the payload.
            encrypted_data: Versioned mapping with algorithm/KDF metadata and
                Base64 string fields.

        Returns:
            The decrypted plaintext bytes.

        Raises:
            ValidationError: If the mapping, its fields, or Base64 values are
                invalid.
            UnsupportedVersionError: If the mapping uses an unknown version.
            IntegrityError: If authentication fails or the password is wrong.
        """
        try:
            if not isinstance(encrypted_data, dict):
                raise ValidationError("Encrypted data must be a dictionary.")

            if any(field not in encrypted_data for field in _VERSIONED_FIELDS):
                raise ValidationError(
                    "One or more required encrypted-data fields are missing."
                )
            metadata = self._validate_metadata(encrypted_data)

            encoded_values = tuple(
                encrypted_data[field] for field in _DATA_FIELDS
            )
            if not all(isinstance(value, str) for value in encoded_values):
                raise ValidationError(
                    "Salt, nonce, and ciphertext fields must be in Base64."
                )

            salt, nonce, ciphertext = (
                base64.b64decode(value, validate=True)
                for value in encoded_values
            )
            if len(salt) != SALT_SIZE:
                raise ValidationError("Invalid salt length.")
            if len(nonce) != AES_GCM_NONCE_SIZE:
                raise ValidationError("Invalid nonce length.")
            if len(ciphertext) < 16:
                raise ValidationError("Ciphertext is too short.")
            password_bytes = prepare_password(password)
            if not password_bytes:
                raise ValidationError("The password must not be empty.")
        except (binascii.Error, ValueError) as e:
            raise ValidationError(
                "The data contains invalid Base64 encoding."
            ) from e
        except UnsupportedVersionError:
            raise
        except CryptoError:
            raise
        except Exception as e:
            raise ValidationError(
                "The encrypted data or password is invalid."
            ) from e

        resolved_key_file = None
        owned_key_file = False
        try:
            resolved_key_file, owned_key_file = self._resolve_key_file(
                key_file,
                required=metadata["requires_key_file"],
            )
            try:
                password_derivator = self._derivator_for(metadata["kdf"])
                associated_data = self._associated_data(metadata)
                key = self.key_derivator.derive(
                    password_bytes,
                    salt,
                    key_file=resolved_key_file,
                    password_derivator=password_derivator,
                )
            except AuthenticationError:
                raise
            except CryptoError:
                raise
            except Exception as e:
                raise ValidationError("Key derivation failed.") from e

            try:
                return self.aes_cipher.decrypt(
                    key,
                    nonce,
                    ciphertext,
                    associated_data=associated_data,
                )
            except IntegrityError:
                raise
            except ValidationError:
                raise
            except AuthenticationError:
                raise
            except Exception as e:
                raise IntegrityError(
                    "Decryption failed: incorrect password or corrupted data."
                ) from e
        except AuthenticationError:
            raise
        except CryptoError:
            raise
        except Exception as e:
            raise ValidationError(
                "The encrypted data or password is invalid."
            ) from e
        finally:
            if owned_key_file and resolved_key_file is not None:
                resolved_key_file.close()

    def _resolve_key_file(
        self,
        key_file: KeyFile | None | _KeyFileUnset,
        *,
        required: bool | None = None,
    ) -> tuple[KeyFile | None, bool]:
        """Resolve and load a key file without retaining it on the orchestrator."""
        if key_file is not _KEY_FILE_UNSET and key_file is not None:
            if not isinstance(key_file, KeyFile):
                raise ValidationError("key_file must be a KeyFile object.")
            if required is False:
                raise ValidationError(
                    "An explicit key file is not allowed when "
                    "requires_key_file is false."
                )
            if required is True or required is None:
                return key_file, False

        if key_file is None:
            if required is True:
                raise ValidationError(
                    "A key file is required by the encrypted data."
                )
            return None, False
        if required is False:
            return None, False

        key_file_config = self._config.KEY_FILE_CONFIG
        if not isinstance(key_file_config, KeyFileConfig):
            raise ValidationError("The key-file configuration is invalid.")
        if type(key_file_config.enabled) is not bool:
            raise ValidationError("The key-file configuration is invalid.")
        if not key_file_config.enabled:
            if required is True:
                raise ValidationError(
                    "A key file is required by the encrypted data."
                )
            return None, False
        if not isinstance(key_file_config.path, (str, os.PathLike)):
            raise ValidationError(
                "The enabled key-file configuration must provide a path."
            )
        return KeyFile.load(
            cast(str | os.PathLike[str], key_file_config.path)
        ), True

    def _metadata(self, requires_key_file: bool = False) -> dict:
        """Return immutable algorithm and KDF parameters for this record."""
        if type(requires_key_file) is not bool:
            raise ValidationError(
                "requires_key_file must be a boolean."
            )
        return {
            "version": _FORMAT_VERSION,
            "algorithm": _ALGORITHM,
            "kdf": {
                "algorithm": _KDF_ALGORITHM,
                "length": self.password_derivator.length,
                "memory_cost": self.password_derivator.memory_cost,
                "time_cost": self.password_derivator.time_cost,
                "parallelism": self.password_derivator.parallelism,
            },
            "password_encoding": _PASSWORD_ENCODING,
            "password_normalization": _PASSWORD_NORMALIZATION,
            "requires_key_file": requires_key_file,
        }

    @staticmethod
    def _associated_data(metadata: dict) -> bytes:
        """Serialize metadata canonically for AES-GCM authentication."""
        return json.dumps(
            metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")

    def _validate_metadata(self, encrypted_data: dict) -> dict:
        """Validate the versioned format metadata before deriving a key."""
        version = encrypted_data["version"]
        if isinstance(version, bool) or not isinstance(version, int):
            raise ValidationError(
                "The encrypted data version must be an integer."
            )
        if version != _FORMAT_VERSION:
            raise UnsupportedVersionError(
                f"Unsupported in-memory encryption format version: {version}."
            )
        if any(field not in encrypted_data for field in _VERSIONED_FIELDS):
            raise ValidationError(
                "One or more required encrypted-data fields are missing."
            )
        if encrypted_data["algorithm"] != _ALGORITHM:
            raise ValidationError("The encryption algorithm is unsupported.")
        if encrypted_data["password_encoding"] != _PASSWORD_ENCODING:
            raise ValidationError("The password encoding is unsupported.")
        if encrypted_data["password_normalization"] != _PASSWORD_NORMALIZATION:
            raise ValidationError("The password normalization is unsupported.")
        if type(encrypted_data["requires_key_file"]) is not bool:
            raise ValidationError(
                "The requires_key_file metadata must be a boolean."
            )

        kdf = encrypted_data["kdf"]
        if not isinstance(kdf, dict) or set(kdf) != {
            "algorithm",
            "length",
            "memory_cost",
            "time_cost",
            "parallelism",
        }:
            raise ValidationError("The Argon2id parameters are invalid.")
        if kdf["algorithm"] != _KDF_ALGORITHM:
            raise ValidationError(
                "The key derivation algorithm is unsupported."
            )
        for field in ("length", "memory_cost", "time_cost", "parallelism"):
            value = kdf[field]
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                raise ValidationError(
                    f"The Argon2id {field} must be a positive integer."
                )
        if kdf["length"] != AES_KEY_SIZE:
            raise ValidationError(
                f"The Argon2id key length must be exactly {AES_KEY_SIZE} bytes."
            )
        if (
            kdf["memory_cost"] > MAX_KDF_MEMORY_COST
            or kdf["time_cost"] > MAX_KDF_TIME_COST
            or kdf["parallelism"] > MAX_KDF_PARALLELISM
            or kdf["memory_cost"] < 8 * kdf["parallelism"]
        ):
            raise ValidationError(
                "The Argon2id parameters exceed permitted limits."
            )
        if self.password_derivator.profile is not KDFProfile.TEST and (
            kdf["memory_cost"] < 64 * 1024
            or kdf["time_cost"] < 3
            or kdf["parallelism"] < 4
        ):
            raise ValidationError(
                "The Argon2id parameters are below the production minimums."
            )
        return {
            key: encrypted_data[key]
            for key in (
                "version",
                "algorithm",
                "kdf",
                "password_encoding",
                "password_normalization",
                "requires_key_file",
            )
        }

    def _derivator_for(
        self, parameters: dict
    ) -> _PasswordDerivatorLike:
        """Use recorded KDF parameters within the local decryption policy."""
        if (
            self.password_derivator.profile is KDFProfile.TEST
            and parameters["length"] == self.password_derivator.length
            and parameters["memory_cost"] == self.password_derivator.memory_cost
            and parameters["time_cost"] == self.password_derivator.time_cost
            and parameters["parallelism"] == self.password_derivator.parallelism
        ):
            return self.password_derivator
        return PasswordDerivator(
            length=parameters["length"],
            memory_cost=parameters["memory_cost"],
            time_cost=parameters["time_cost"],
            parallelism=parameters["parallelism"],
            profile=(
                KDFProfile.TEST
                if self.password_derivator.profile is KDFProfile.TEST
                else KDFProfile.DECRYPTION
            ),
            max_memory_cost=MAX_KDF_MEMORY_COST,
            max_time_cost=MAX_KDF_TIME_COST,
            max_parallelism=MAX_KDF_PARALLELISM,
        )
