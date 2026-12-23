"""Project-wide settings grouped by feature."""

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Final

from shared_exceptions import ValidationError

TAG_SIZE: Final[int] = 16
SALT_SIZE: Final[int] = 16
AES_KEY_SIZE: Final[int] = 32
AES_GCM_NONCE_SIZE: Final[int] = 12
NONCE_BASE_SIZE: Final[int] = 4
MAX_KDF_MEMORY_COST: Final[int] = 256 * 1024
MAX_KDF_TIME_COST: Final[int] = 5
MAX_KDF_PARALLELISM: Final[int] = 16
MAX_CONCURRENT_KDFS: Final[int] = 1
KDF_QUEUE_TIMEOUT_SECONDS: Final[float] = 1.0
ABSOLUTE_MAX_CHUNK_SIZE: Final[int] = 1024 * 1024


class KDFProfile(str, Enum):
    """Security policy applied to Argon2id parameters."""

    PRODUCTION = "production"
    TEST = "test"
    DECRYPTION = "decryption"


@dataclass(frozen=True, init=False)
class KeyFileConfig:
    """Configuration for the default key-file path.

    This class only stores validated settings. Paths are not resolved and are
    not checked against the filesystem. Set ``enabled=True`` and provide
    ``path``, then pass this config through a ``Crypto`` instance to the file
    APIs or ``EncryptionOrchestrator`` to load this key file by default.
    Direct stream APIs require an explicit :class:`authentification.KeyFile`.
    Loading, creating, or reading a key file remains the responsibility of
    :class:`authentification.KeyFile`.
    """

    enabled: bool
    path: Path | None

    def __init__(
        self,
        enabled: bool = False,
        path: str | Path | None = None,
    ) -> None:
        if type(enabled) is not bool:
            raise ValidationError("enabled must be a bool.")
        if path is not None and not isinstance(path, (str, Path)):
            raise ValidationError("path must be a str, Path, or None.")
        if isinstance(path, str) and not path.strip():
            raise ValidationError("path must not be empty or whitespace.")
        if enabled and path is None:
            raise ValidationError("path is required when enabled is True.")

        object.__setattr__(self, "enabled", enabled)
        object.__setattr__(
            self, "path", Path(path) if isinstance(path, str) else path
        )


@dataclass(frozen=True)
class Crypto:
    """Magic identifier, chunking, and Argon2id parameters for cryptographic
    operations.

    Structural format sizes are fixed by the module-level constants. The
    defaults define production Argon2id costs and maximum accepted resource
    costs during decryption. Use the test profile explicitly when creating
    streams with low costs for automated tests.

    Attributes:
        MAGIC_BYTES: Four-byte format/version identifier stored in each header.
        CHUNK_SIZE: Plaintext bytes processed per encrypted stream record.
        TIME_COST: Default Argon2id iteration count.
        MEMORY_COST: Default Argon2id memory cost in KiB.
        PARALLELISM: Default Argon2id lane count.
        KDF_PROFILE: Security policy applied to parameters used for encryption.
        MAX_TIME_COST: Maximum KDF iterations accepted from a file header.
        MAX_MEMORY_COST: Maximum KDF memory accepted from a file header,
            in KiB.
        MAX_PARALLELISM: Maximum KDF lanes accepted from a file header.
        MAX_CHUNK_SIZE: Maximum plaintext chunk size accepted from a header,
            which may be lowered but not raised above
            ``ABSOLUTE_MAX_CHUNK_SIZE``.
        KEY_FILE_CONFIG: Default key-file configuration.
    """

    MAGIC_BYTES: bytes = b"CRP1"
    CHUNK_SIZE: int = 65536

    # Memory-hard defaults raise the cost of offline password guessing while
    # remaining practical for interactive use.
    TIME_COST: int = 3
    MEMORY_COST: int = 65536
    PARALLELISM: int = 4
    KDF_PROFILE: KDFProfile = KDFProfile.PRODUCTION

    # Header values are untrusted, so cap KDF work before deriving a key to
    # prevent crafted files from exhausting local resources.
    MAX_TIME_COST: int = MAX_KDF_TIME_COST
    MAX_MEMORY_COST: int = MAX_KDF_MEMORY_COST
    MAX_PARALLELISM: int = MAX_KDF_PARALLELISM
    MAX_CHUNK_SIZE: int = ABSOLUTE_MAX_CHUNK_SIZE
    KEY_FILE_CONFIG: KeyFileConfig = field(default_factory=KeyFileConfig)


@dataclass(frozen=True)
class Steganography:
    """Settings for steganography features."""


@dataclass
class Files:
    """Mutable default paths and other settings for file operations."""

    dest_path: str | Path | None = None
    output_name: str | None = None


files: Files = Files()
"""Project-wide file-operation settings when a function destination is
omitted.
"""
