"""Argon2id key derivation for password-based encryption."""

from dataclasses import dataclass
from threading import BoundedSemaphore

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from config import (
    AES_KEY_SIZE,
    KDF_QUEUE_TIMEOUT_SECONDS,
    MAX_CONCURRENT_KDFS,
    MAX_KDF_MEMORY_COST,
    MAX_KDF_PARALLELISM,
    MAX_KDF_TIME_COST,
    KDFProfile,
)

from .exceptions import KDFBusyError, ValidationError

_KDF_SEMAPHORE = BoundedSemaphore(MAX_CONCURRENT_KDFS)


@dataclass(frozen=True, init=False)
class PasswordDerivator:
    """Derive fixed-length keys from passwords with Argon2id.

    Instances validate their Argon2id work factors and, when required by the
    security profile, the accepted resource ceilings. A process-wide semaphore
    limits concurrent native key derivation operations.
    """

    length: int
    memory_cost: int
    time_cost: int
    parallelism: int
    profile: KDFProfile
    max_memory_cost: int | None
    max_time_cost: int | None
    max_parallelism: int | None

    def __init__(
        self,
        length: int = AES_KEY_SIZE,
        memory_cost: int = 65536,
        time_cost: int = 3,
        parallelism: int = 4,
        profile: KDFProfile = KDFProfile.PRODUCTION,
        max_memory_cost: int | None = None,
        max_time_cost: int | None = None,
        max_parallelism: int | None = None,
    ):
        """Configure the output length and Argon2id work factors.

        Args:
            length: Derived key length in bytes.
            memory_cost: Argon2id memory cost in KiB.
            time_cost: Number of Argon2id iterations.
            parallelism: Number of Argon2id lanes.
            profile: Security policy for the supplied costs. Production
                and normal decryption enforce secure minimums; tests may opt
                into weaker costs. Decryption also requires explicit resource
                ceilings.
            max_memory_cost: Optional maximum memory cost in KiB.
            max_time_cost: Optional maximum iteration count.
            max_parallelism: Optional maximum number of lanes.

        Raises:
            ValidationError: If a parameter is outside its profile's
                permitted range.
        """
        try:
            profile = KDFProfile(profile)
        except (TypeError, ValueError) as error:
            raise ValidationError(
                f"Unknown Argon2id security profile: {profile!r}."
            ) from error

        for name, value in (
            ("length", length),
            ("memory_cost", memory_cost),
            ("time_cost", time_cost),
            ("parallelism", parallelism),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(f"{name} must be an integer.")
            if value <= 0:
                raise ValidationError(f"{name} must be positive.")

        if length < 4:
            raise ValidationError("length must be at least 4 bytes.")
        if memory_cost < 8 * parallelism:
            raise ValidationError(
                "memory_cost must be at least 8 KiB per lane."
            )

        if profile is KDFProfile.PRODUCTION and (
            memory_cost < 64 * 1024 or time_cost < 3 or parallelism < 4
        ):
            raise ValidationError(
                "Production Argon2id parameters must use at least "
                "64 MiB, 3 iterations, and 4 lanes."
            )
        if profile is KDFProfile.DECRYPTION and (
            memory_cost < 64 * 1024 or time_cost < 3 or parallelism < 4
        ):
            raise ValidationError(
                "Decryption Argon2id parameters must use at least "
                "64 MiB, 3 iterations, and 4 lanes."
            )

        ceilings = {
            "max_memory_cost": (max_memory_cost, MAX_KDF_MEMORY_COST),
            "max_time_cost": (max_time_cost, MAX_KDF_TIME_COST),
            "max_parallelism": (max_parallelism, MAX_KDF_PARALLELISM),
        }
        for name, (limit, ceiling) in ceilings.items():
            if limit is not None:
                if isinstance(limit, bool) or not isinstance(limit, int):
                    raise ValidationError(f"{name} must be an integer.")
                if limit <= 0:
                    raise ValidationError(f"{name} must be positive.")
                if limit > ceiling:
                    ceiling_name = (
                        "production"
                        if profile is KDFProfile.PRODUCTION
                        else "absolute"
                    )
                    raise ValidationError(
                        f"{name} cannot exceed the {ceiling_name} ceiling "
                        f"of {ceiling}."
                    )

        parameter_ceilings = {
            "memory_cost": (memory_cost, MAX_KDF_MEMORY_COST),
            "time_cost": (time_cost, MAX_KDF_TIME_COST),
            "parallelism": (parallelism, MAX_KDF_PARALLELISM),
        }
        for name, (value, ceiling) in parameter_ceilings.items():
            if value > ceiling:
                raise ValidationError(
                    f"{name} exceeds the absolute ceiling of {ceiling}."
                )

        if profile is KDFProfile.PRODUCTION:
            max_memory_cost = (
                MAX_KDF_MEMORY_COST
                if max_memory_cost is None
                else max_memory_cost
            )
            max_time_cost = (
                MAX_KDF_TIME_COST if max_time_cost is None else max_time_cost
            )
            max_parallelism = (
                MAX_KDF_PARALLELISM
                if max_parallelism is None
                else max_parallelism
            )

        limits = {
            "max_memory_cost": (max_memory_cost, memory_cost),
            "max_time_cost": (max_time_cost, time_cost),
            "max_parallelism": (max_parallelism, parallelism),
        }
        for name, (limit, value) in limits.items():
            if limit is not None:
                if value > limit:
                    raise ValidationError(
                        f"{name.removeprefix('max_')} exceeds {name}."
                    )

        if profile is KDFProfile.DECRYPTION and any(
            limit is None for limit, _ in limits.values()
        ):
            raise ValidationError(
                "The decryption profile requires all three resource limits."
            )

        object.__setattr__(self, "length", length)
        object.__setattr__(self, "memory_cost", memory_cost)
        object.__setattr__(self, "time_cost", time_cost)
        object.__setattr__(self, "parallelism", parallelism)
        object.__setattr__(self, "profile", profile)
        object.__setattr__(self, "max_memory_cost", max_memory_cost)
        object.__setattr__(self, "max_time_cost", max_time_cost)
        object.__setattr__(self, "max_parallelism", max_parallelism)

    def derive(self, password: bytes, salt: bytes) -> bytes:
        """Derive a key from prepared password bytes.

        Args:
            password: UTF-8 password bytes prepared by the calling API, or
                raw bytes when using the legacy byte-password interface.
            salt: Salt passed to Argon2id; callers should use a fresh,
                unpredictable salt for each independent encryption.

        Returns:
            A byte string of ``length`` bytes.

        Raises:
            ValidationError: If ``password`` or ``salt`` has an invalid type,
                or if ``salt`` is shorter than 8 bytes.
            KDFBusyError: If the process-wide key-derivation semaphore is
                unavailable within the configured queue timeout.

        Unexpected errors from Argon2id are propagated unchanged.
        """
        if not isinstance(password, bytes):
            raise ValidationError(
                "Password must be bytes prepared by the caller."
            )
        if not isinstance(salt, bytes):
            raise ValidationError("Salt must be bytes.")
        if len(salt) < 8:
            raise ValidationError("Salt must be at least 8 bytes long.")
        # The semaphore bounds process-wide memory use: native Argon2id
        # allocates
        # memory synchronously and cannot be interrupted safely after starting.
        kdf = Argon2id(
            salt=salt,
            length=self.length,
            iterations=self.time_cost,
            lanes=self.parallelism,
            memory_cost=self.memory_cost,
        )
        if not _KDF_SEMAPHORE.acquire(timeout=KDF_QUEUE_TIMEOUT_SECONDS):
            raise KDFBusyError(
                "Key derivation is busy; resource admission timed out."
            )
        try:
            derived_key = kdf.derive(password)
            if type(derived_key) is not bytes:
                raise RuntimeError("Argon2id derive() must return bytes.")
            if len(derived_key) != self.length:
                raise RuntimeError(
                    "Argon2id derive() returned "
                    f"{len(derived_key)} bytes; expected {self.length}."
                )
            return derived_key
        finally:
            _KDF_SEMAPHORE.release()
