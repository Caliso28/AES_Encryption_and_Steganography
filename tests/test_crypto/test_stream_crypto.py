import io
import struct
from dataclasses import replace
from typing import BinaryIO, Callable, cast

import pytest

from authentification.exceptions import AuthenticationError, KeyFileStateError
from authentification.key_file import KeyFile
from config import (
    ABSOLUTE_MAX_CHUNK_SIZE,
    MAX_KDF_MEMORY_COST,
    NONCE_BASE_SIZE,
    SALT_SIZE,
    TAG_SIZE,
    Crypto,
    KDFProfile,
)
from crypto.aes_cipher import AESCipher
from crypto.encryption_key_derivator import EncryptionKeyDerivator
from crypto.exceptions import (
    CryptoError,
    CryptoFileError,
    HeaderError,
    IntegrityError,
    KDFBusyError,
    TruncatedStreamError,
    UnsupportedVersionError,
    ValidationError,
)
from crypto.password_derivator import PasswordDerivator
from crypto.password_utils import prepare_password
from crypto.stream_crypto import (
    _HEADER_STRUCT,
    _record_aad,
    decrypt_stream,
    encrypt_stream,
)

PASSWORD = "test passphrase"


def test_format_sizes_are_fixed_constants():
    assert (SALT_SIZE, NONCE_BASE_SIZE, TAG_SIZE) == (16, 4, 16)

    with pytest.raises(TypeError):
        cast(Callable[..., Crypto], Crypto)(TAG_SIZE=32)


@pytest.fixture
def config():
    return Crypto(
        CHUNK_SIZE=32,
        MEMORY_COST=8 * 1024,
        TIME_COST=1,
        PARALLELISM=1,
        KDF_PROFILE=KDFProfile.TEST,
    )


def encrypt(
    data: bytes,
    password: str | bytes = PASSWORD,
    config: Crypto | None = None,
) -> bytes:
    effective_config = config or Crypto(
        CHUNK_SIZE=32,
        MEMORY_COST=8 * 1024,
        TIME_COST=1,
        PARALLELISM=1,
        KDF_PROFILE=KDFProfile.TEST,
    )
    return b"".join(
        encrypt_stream(io.BytesIO(data), password, effective_config)
    )


def test_new_stream_uses_crp1(config):
    encrypted = encrypt(b"secret", config=config)

    assert encrypted[:4] == b"CRP1"


def test_header_size_and_fields(config):
    header = next(encrypt_stream(io.BytesIO(b""), PASSWORD, config))

    assert _HEADER_STRUCT.size == 41
    (
        magic,
        requires_key_file,
        salt,
        time_cost,
        memory_cost,
        parallelism,
        chunk_size,
        nonce_base,
    ) = _HEADER_STRUCT.unpack(header)

    assert magic == b"CRP1"
    assert requires_key_file == 0
    assert len(salt) == SALT_SIZE
    assert (time_cost, memory_cost, parallelism) == (
        config.TIME_COST,
        config.MEMORY_COST,
        config.PARALLELISM,
    )
    assert chunk_size == config.CHUNK_SIZE
    assert len(nonce_base) == NONCE_BASE_SIZE


def test_header_requires_key_file_and_derivation_receives_key_file(
    config, tmp_path, monkeypatch
):
    key_file = KeyFile.generate(tmp_path / "key.bin")
    captured = {}

    def capture_derivation(
        self,
        password,
        salt,
        *,
        key_file,
        password_derivator,
    ):
        del self
        captured["password"] = password
        captured["salt"] = salt
        captured["key_file"] = key_file
        captured["password_derivator"] = password_derivator
        captured["memory_cost"] = password_derivator.memory_cost
        captured["time_cost"] = password_derivator.time_cost
        captured["parallelism"] = password_derivator.parallelism
        return b"k" * 32

    monkeypatch.setattr(
        EncryptionKeyDerivator,
        "derive",
        capture_derivation,
    )

    blocks = iter(encrypt_stream(
        io.BytesIO(b"data"),
        PASSWORD,
        config,
        key_file=key_file,
    ))
    header = next(blocks)

    fields = _HEADER_STRUCT.unpack(header)
    assert fields[1] == 1
    assert captured["key_file"] is key_file
    assert captured["password"] == prepare_password(PASSWORD)
    assert len(captured["salt"]) == SALT_SIZE
    assert (
        captured["memory_cost"],
        captured["time_cost"],
        captured["parallelism"],
    ) == (
        config.MEMORY_COST,
        config.TIME_COST,
        config.PARALLELISM,
    )
    assert key_file.is_closed is False
    key_file.close()


def test_header_aad_uses_the_exact_emitted_header(
    config, tmp_path, monkeypatch
):
    key_file = KeyFile.generate(tmp_path / "aad-key.bin")
    captured_aads = []
    original_encrypt = AESCipher.encrypt

    def capture_encrypt(
        self,
        key,
        nonce,
        plaintext,
        *,
        associated_data,
    ):
        captured_aads.append(associated_data)
        return original_encrypt(
            self,
            key,
            nonce,
            plaintext,
            associated_data=associated_data,
        )

    monkeypatch.setattr(AESCipher, "encrypt", capture_encrypt)
    blocks = list(encrypt_stream(
        io.BytesIO(b"data"),
        PASSWORD,
        config,
        key_file=key_file,
    ))
    header = blocks[0]

    assert captured_aads
    assert all(aad.startswith(b"CRP1-RECORD\x00" + header) for aad in captured_aads)
    assert key_file.is_closed is False
    key_file.close()


@pytest.mark.parametrize("invalid_key_file", [object(), "key.bin", 123])
def test_invalid_key_file_object_is_rejected(config, invalid_key_file):
    with pytest.raises(ValidationError, match="KeyFile"):
        b"".join(encrypt_stream(
            io.BytesIO(b"data"),
            PASSWORD,
            config,
            key_file=invalid_key_file,
        ))


def test_closed_key_file_error_is_propagated(config, tmp_path):
    key_file = KeyFile.generate(tmp_path / "closed.bin")
    key_file.close()

    with pytest.raises(KeyFileStateError, match="closed"):
        b"".join(encrypt_stream(
            io.BytesIO(b"data"),
            PASSWORD,
            config,
            key_file=key_file,
        ))

    assert key_file.is_closed is True


def test_key_file_remains_open_after_success(config, tmp_path):
    key_file = KeyFile.generate(tmp_path / "open.bin")

    b"".join(encrypt_stream(
        io.BytesIO(b"data"),
        PASSWORD,
        config,
        key_file=key_file,
    ))

    assert key_file.is_closed is False
    key_file.close()


def test_key_file_remains_open_after_derivation_failure(config, tmp_path, monkeypatch):
    key_file = KeyFile.generate(tmp_path / "open-after-error.bin")
    busy_error = KDFBusyError("busy")

    def fail_derivation(self, *args, **kwargs):
        del self, args, kwargs
        raise busy_error

    monkeypatch.setattr(
        EncryptionKeyDerivator,
        "derive",
        fail_derivation,
    )

    with pytest.raises(KDFBusyError) as raised:
        b"".join(encrypt_stream(
            io.BytesIO(b"data"),
            PASSWORD,
            config,
            key_file=key_file,
        ))

    assert raised.value is busy_error
    assert key_file.is_closed is False
    key_file.close()


def test_record_aad_uses_exact_header_and_big_endian_metadata():
    header = b"CRP1" + bytes(range(37))
    metadata = struct.pack(">QBI", 2, 0x01, 7)

    assert (
        _record_aad(
            header,
            2,
            0x01,
            7,
        )
        == b"CRP1-RECORD\x00" + header + metadata
    )


def test_password_preparation_normalizes_then_encodes():
    composed = prepare_password("caf\u00e9")
    decomposed = prepare_password("cafe\u0301")

    assert composed == decomposed == b"caf\xc3\xa9"


@pytest.mark.parametrize("password", [None, 42, b"password"])
def test_password_preparation_rejects_non_string_values(password):
    with pytest.raises(ValidationError, match="password"):
        prepare_password(password)


@pytest.mark.parametrize(
    "data", [b"", b"a", b"x" * 31, b"x" * 32, b"x" * 33, b"x" * 97]
)
def test_stream_round_trip_across_chunk_boundaries(config, data):
    encrypted = b"".join(encrypt_stream(io.BytesIO(data), PASSWORD, config))

    assert len(encrypted[:41]) == 41
    assert (
        b"".join(decrypt_stream(io.BytesIO(encrypted), PASSWORD, config))
        == data
    )


@pytest.mark.parametrize("password", [PASSWORD, PASSWORD.encode("utf-8")])
def test_stream_round_trip_accepts_string_and_bytes_passwords(
    config, password
):
    encrypted = b"".join(
        encrypt_stream(io.BytesIO(b"secret"), password, config)
    )

    assert (
        b"".join(decrypt_stream(io.BytesIO(encrypted), password, config))
        == b"secret"
    )


@pytest.mark.parametrize(
    ("encryption_password", "decryption_password"),
    [
        ("caf\u00e9", "caf\u00e9"),
        ("cafe\u0301", "cafe\u0301"),
        ("caf\u00e9", "cafe\u0301"),
        ("cafe\u0301", "caf\u00e9"),
    ],
)
def test_stream_normalizes_unicode_passwords(
    config, encryption_password, decryption_password
):
    encrypted = encrypt(
        b"Unicode password",
        encryption_password,
        config,
    )

    assert (
        b"".join(
            decrypt_stream(io.BytesIO(encrypted), decryption_password, config)
        )
        == b"Unicode password"
    )


def test_wrong_password_is_rejected(config):
    encrypted = encrypt(b"secret", config=config)

    with pytest.raises(IntegrityError):
        b"".join(decrypt_stream(io.BytesIO(encrypted), "incorrect", config))


def test_modified_ciphertext_is_rejected(config):
    encrypted = bytearray(encrypt(b"secret", config=config))
    encrypted[41] ^= 1

    with pytest.raises(IntegrityError):
        b"".join(decrypt_stream(io.BytesIO(encrypted), PASSWORD, config))


def test_truncated_final_ciphertext_is_rejected(config):
    encrypted = encrypt(b"x" * 40, config=config)[:-1]

    with pytest.raises(IntegrityError):
        b"".join(decrypt_stream(io.BytesIO(encrypted), PASSWORD, config))


def test_stream_without_a_valid_final_record_is_rejected(config):
    encrypted = encrypt(b"x" * 40, config=config)
    final_record_size = 8 + TAG_SIZE

    with pytest.raises(IntegrityError):
        b"".join(
            decrypt_stream(
                io.BytesIO(encrypted[:-final_record_size]),
                PASSWORD,
                config,
            )
        )


def test_truncated_header_raises_header_error(config):
    header_size = _HEADER_STRUCT.size
    valid_header = encrypt(b"", config=config)[:header_size]

    for truncated_size in (0, 4, header_size - 1):
        with pytest.raises(HeaderError):
            b"".join(
                decrypt_stream(
                    io.BytesIO(valid_header[:truncated_size]),
                    PASSWORD,
                    config,
                )
            )


def test_unsupported_magic_bytes_are_rejected(config):
    encrypted = bytearray(encrypt(b"secret", config=config))
    encrypted[:4] = b"BAD!"

    with pytest.raises(UnsupportedVersionError):
        b"".join(decrypt_stream(io.BytesIO(encrypted), PASSWORD, config))


@pytest.mark.parametrize("requires_key_file", [2, 255])
def test_unsupported_requires_key_file_values_are_rejected_before_derivation(
    config, monkeypatch, requires_key_file
):
    header = bytearray(encrypt(b"", config=config)[:_HEADER_STRUCT.size])
    header[4] = requires_key_file
    derive_called = False

    def fail_if_derived(*args, **kwargs):
        del args, kwargs
        nonlocal derive_called
        derive_called = True
        raise AssertionError("Password derivation must not be attempted.")

    monkeypatch.setattr(PasswordDerivator, "derive", fail_if_derived)

    with pytest.raises(HeaderError, match="requires_key_file"):
        b"".join(decrypt_stream(io.BytesIO(header), PASSWORD, config))

    assert derive_called is False


def test_stream_round_trip_with_key_file(config, tmp_path):
    key_file = KeyFile.generate(tmp_path / "stream-key.bin")
    plaintext = b"stream encrypted with a key file"
    encrypted = b"".join(
        encrypt_stream(
            io.BytesIO(plaintext),
            PASSWORD,
            config,
            key_file=key_file,
        )
    )

    assert (
        b"".join(
            decrypt_stream(
                io.BytesIO(encrypted),
                PASSWORD,
                config,
                key_file=key_file,
            )
        )
        == plaintext
    )
    assert key_file.is_closed is False
    key_file.close()


def test_decryption_passes_key_file_and_header_kdf_parameters(
    config, tmp_path, monkeypatch
):
    key_file = KeyFile.generate(tmp_path / "derive-key.bin")
    encrypted = b"".join(
        encrypt_stream(
            io.BytesIO(b"payload"),
            PASSWORD,
            config,
            key_file=key_file,
        )
    )
    captured = {}
    original_derive = EncryptionKeyDerivator.derive

    def capture_derivation(
        self,
        password,
        salt,
        *,
        key_file=None,
        password_derivator=None,
    ):
        assert password_derivator is not None
        captured["key_file"] = key_file
        captured["password_derivator"] = password_derivator
        captured["memory_cost"] = password_derivator.memory_cost
        captured["time_cost"] = password_derivator.time_cost
        captured["parallelism"] = password_derivator.parallelism
        return original_derive(
            self,
            password,
            salt,
            key_file=key_file,
            password_derivator=password_derivator,
        )

    monkeypatch.setattr(
        EncryptionKeyDerivator, "derive", capture_derivation
    )

    assert b"".join(
        decrypt_stream(
            io.BytesIO(encrypted),
            PASSWORD,
            config,
            key_file=key_file,
        )
    ) == b"payload"
    assert captured["key_file"] is key_file
    assert (
        captured["memory_cost"],
        captured["time_cost"],
        captured["parallelism"],
    ) == (config.MEMORY_COST, config.TIME_COST, config.PARALLELISM)
    assert key_file.is_closed is False
    key_file.close()


def test_key_file_header_requires_file(config, monkeypatch):
    header = bytearray(encrypt(b"", config=config)[:_HEADER_STRUCT.size])
    header[4] = 1
    derive_called = False

    def fail_if_derived(*args, **kwargs):
        del args, kwargs
        nonlocal derive_called
        derive_called = True
        raise AssertionError("Password derivation must not be attempted.")

    monkeypatch.setattr(PasswordDerivator, "derive", fail_if_derived)

    with pytest.raises(ValidationError, match="key file is required"):
        b"".join(decrypt_stream(io.BytesIO(header), PASSWORD, config))

    assert derive_called is False


def test_key_file_is_rejected_when_header_does_not_require_it(
    config, tmp_path
):
    key_file = KeyFile.generate(tmp_path / "unexpected-key.bin")
    encrypted = encrypt(b"payload", config=config)

    with pytest.raises(ValidationError, match="not allowed"):
        b"".join(
            decrypt_stream(
                io.BytesIO(encrypted),
                PASSWORD,
                config,
                key_file=key_file,
            )
        )

    assert key_file.is_closed is False
    key_file.close()


def test_wrong_key_file_content_fails_authentication(config, tmp_path):
    encryption_key_file = KeyFile.generate(tmp_path / "right-key.bin")
    wrong_key_file = KeyFile.generate(tmp_path / "wrong-key.bin")
    encrypted = b"".join(
        encrypt_stream(
            io.BytesIO(b"payload"),
            PASSWORD,
            config,
            key_file=encryption_key_file,
        )
    )

    with pytest.raises(IntegrityError):
        b"".join(
            decrypt_stream(
                io.BytesIO(encrypted),
                PASSWORD,
                config,
                key_file=wrong_key_file,
            )
        )

    assert wrong_key_file.is_closed is False
    encryption_key_file.close()
    wrong_key_file.close()


def test_closed_key_file_error_is_propagated_during_decryption(
    config, tmp_path
):
    key_file = KeyFile.generate(tmp_path / "closed-decrypt-key.bin")
    encrypted = b"".join(
        encrypt_stream(
            io.BytesIO(b"payload"),
            PASSWORD,
            config,
            key_file=key_file,
        )
    )
    key_file.close()

    with pytest.raises(KeyFileStateError, match="closed"):
        b"".join(
            decrypt_stream(
                io.BytesIO(encrypted),
                PASSWORD,
                config,
                key_file=key_file,
            )
        )

    assert key_file.is_closed is True


def test_key_file_remains_open_after_decryption_derivation_failure(
    config, tmp_path, monkeypatch
):
    key_file = KeyFile.generate(tmp_path / "decrypt-key-derivation-error.bin")
    encrypted = b"".join(
        encrypt_stream(
            io.BytesIO(b"payload"),
            PASSWORD,
            config,
            key_file=key_file,
        )
    )
    busy_error = KDFBusyError("busy")

    def fail_derivation(self, *args, **kwargs):
        del self, args, kwargs
        raise busy_error

    monkeypatch.setattr(EncryptionKeyDerivator, "derive", fail_derivation)

    with pytest.raises(KDFBusyError) as raised:
        b"".join(
            decrypt_stream(
                io.BytesIO(encrypted),
                PASSWORD,
                config,
                key_file=key_file,
            )
        )

    assert raised.value is busy_error
    assert key_file.is_closed is False
    key_file.close()


def test_key_file_remains_open_after_decryption_integrity_failure(
    config, tmp_path
):
    key_file = KeyFile.generate(tmp_path / "decrypt-key-integrity-error.bin")
    encrypted = bytearray(
        b"".join(
            encrypt_stream(
                io.BytesIO(b"payload"),
                PASSWORD,
                config,
                key_file=key_file,
            )
        )
    )
    encrypted[_HEADER_STRUCT.size] ^= 1

    with pytest.raises(IntegrityError):
        b"".join(
            decrypt_stream(
                io.BytesIO(encrypted),
                PASSWORD,
                config,
                key_file=key_file,
            )
        )

    assert key_file.is_closed is False
    key_file.close()


def test_modified_requires_key_file_header_fails_authentication(
    config, tmp_path
):
    key_file = KeyFile.generate(tmp_path / "tampered-header-key.bin")
    encrypted = bytearray(encrypt(b"payload", config=config))
    encrypted[4] = 1

    with pytest.raises(IntegrityError):
        b"".join(
            decrypt_stream(
                io.BytesIO(encrypted),
                PASSWORD,
                config,
                key_file=key_file,
            )
        )

    assert key_file.is_closed is False
    key_file.close()


def test_clearing_requires_key_file_header_fails_authentication(
    config, tmp_path
):
    key_file = KeyFile.generate(tmp_path / "cleared-header-key.bin")
    encrypted = bytearray(
        b"".join(
            encrypt_stream(
                io.BytesIO(b"payload"),
                PASSWORD,
                config,
                key_file=key_file,
            )
        )
    )
    original = bytes(encrypted)

    assert _HEADER_STRUCT.unpack(encrypted[:_HEADER_STRUCT.size])[1] == 1
    encrypted[4] = 0
    assert encrypted[:4] + encrypted[5:] == original[:4] + original[5:]

    try:
        with pytest.raises(IntegrityError):
            b"".join(
                decrypt_stream(
                    io.BytesIO(encrypted),
                    PASSWORD,
                    config,
                )
            )
    finally:
        key_file.close()


@pytest.mark.parametrize(
    ("time_cost", "memory_cost", "parallelism"),
    [
        (11, 8 * 1024, 1),
        (1, MAX_KDF_MEMORY_COST + 1, 1),
        (1, 1024 * 1024, 1),
        (1, 8 * 1024, 17),
    ],
)
def test_unsafe_kdf_parameters_in_header_are_rejected(
    config, time_cost, memory_cost, parallelism
):
    header = struct.pack(
        ">4sB16sIIII4s",
        config.MAGIC_BYTES,
        0,
        b"s" * 16,
        time_cost,
        memory_cost,
        parallelism,
        config.CHUNK_SIZE,
        b"n" * 4,
    )

    with pytest.raises(
        HeaderError, match="outside the permitted security limits"
    ):
        b"".join(decrypt_stream(io.BytesIO(header), PASSWORD, config))


@pytest.mark.parametrize(
    ("time_cost", "memory_cost", "parallelism"),
    [(0, 8 * 1024, 1), (1, 0, 1), (1, 8 * 1024, 0), (1, 8, 2)],
)
def test_invalid_kdf_parameters_in_header_are_rejected(
    config, time_cost, memory_cost, parallelism
):
    header = struct.pack(
        ">4sB16sIIII4s",
        config.MAGIC_BYTES,
        0,
        b"s" * 16,
        time_cost,
        memory_cost,
        parallelism,
        config.CHUNK_SIZE,
        b"n" * 4,
    )

    with pytest.raises(HeaderError, match="Argon2id"):
        b"".join(decrypt_stream(io.BytesIO(header), PASSWORD, config))


def test_zero_chunk_size_in_header_is_rejected(config):
    header = struct.pack(
        ">4sB16sIIII4s",
        config.MAGIC_BYTES,
        0,
        b"s" * 16,
        config.TIME_COST,
        config.MEMORY_COST,
        config.PARALLELISM,
        0,
        b"n" * 4,
    )

    with pytest.raises(HeaderError, match="Chunk size"):
        b"".join(decrypt_stream(io.BytesIO(header), PASSWORD, config))


def test_chunk_size_above_configured_maximum_is_rejected_before_body_read(
    config,
):
    header = struct.pack(
        ">4sB16sIIII4s",
        config.MAGIC_BYTES,
        0,
        b"s" * 16,
        config.TIME_COST,
        config.MEMORY_COST,
        config.PARALLELISM,
        config.MAX_CHUNK_SIZE + 1,
        b"n" * 4,
    )

    class TrackingStream(io.BytesIO):
        def __init__(self, data):
            super().__init__(data)
            self.read_sizes = []

        def read(self, size: int | None = -1) -> bytes:
            self.read_sizes.append(size)
            return super().read(size)

    stream = TrackingStream(header + b"unread body")

    with pytest.raises(HeaderError, match="Chunk size"):
        b"".join(decrypt_stream(stream, PASSWORD, config))

    assert stream.read_sizes == [_HEADER_STRUCT.size]


def test_encryption_chunk_size_above_configured_maximum_is_rejected(config):
    invalid_config = replace(
        config,
        CHUNK_SIZE=config.MAX_CHUNK_SIZE + 1,
    )

    with pytest.raises(ValidationError, match="Invalid chunk size"):
        b"".join(encrypt_stream(io.BytesIO(b"data"), PASSWORD, invalid_config))


def test_encryption_maximum_above_absolute_limit_is_rejected(config):
    invalid_config = replace(
        config,
        MAX_CHUNK_SIZE=ABSOLUTE_MAX_CHUNK_SIZE + 1,
    )

    with pytest.raises(ValidationError, match="Invalid chunk size"):
        b"".join(encrypt_stream(io.BytesIO(b"data"), PASSWORD, invalid_config))


def test_decryption_maximum_above_absolute_limit_is_rejected(config):
    invalid_config = replace(
        config,
        MAX_CHUNK_SIZE=ABSOLUTE_MAX_CHUNK_SIZE + 1,
    )

    with pytest.raises(
        ValidationError,
        match="The maximum chunk size is invalid",
    ):
        b"".join(decrypt_stream(io.BytesIO(b""), PASSWORD, invalid_config))


def test_chunk_size_above_absolute_maximum_is_rejected_before_body_read(
    config,
):
    permissive_config = replace(
        config,
        MAX_CHUNK_SIZE=ABSOLUTE_MAX_CHUNK_SIZE,
    )
    header = struct.pack(
        ">4sB16sIIII4s",
        config.MAGIC_BYTES,
        0,
        b"s" * 16,
        config.TIME_COST,
        config.MEMORY_COST,
        config.PARALLELISM,
        ABSOLUTE_MAX_CHUNK_SIZE + 1,
        b"n" * 4,
    )

    class TrackingStream(io.BytesIO):
        def __init__(self, data):
            super().__init__(data)
            self.read_sizes = []

        def read(self, size: int | None = -1) -> bytes:
            self.read_sizes.append(size)
            return super().read(size)

    stream = TrackingStream(header + b"unread body")

    with pytest.raises(HeaderError, match="Chunk size"):
        b"".join(decrypt_stream(stream, PASSWORD, permissive_config))

    assert stream.read_sizes == [_HEADER_STRUCT.size]


def test_low_cost_encryption_requires_explicit_test_profile(config):
    production_config = replace(config, KDF_PROFILE=KDFProfile.PRODUCTION)

    with pytest.raises(
        ValidationError, match="Production Argon2id parameters"
    ):
        b"".join(
            encrypt_stream(io.BytesIO(b"data"), PASSWORD, production_config)
        )


def test_low_cost_stream_decryption_requires_test_profile(config):
    encrypted = encrypt(b"secret", config=config)
    production_config = replace(config, KDF_PROFILE=KDFProfile.PRODUCTION)

    with pytest.raises(
        HeaderError, match="outside the permitted security limits"
    ):
        b"".join(
            decrypt_stream(io.BytesIO(encrypted), PASSWORD, production_config)
        )


def test_configured_maximum_chunk_size_is_accepted(config):
    bounded_config = replace(config, CHUNK_SIZE=64, MAX_CHUNK_SIZE=64)
    encrypted = b"".join(
        encrypt_stream(io.BytesIO(b"x" * 65), PASSWORD, bounded_config)
    )

    assert (
        b"".join(
            decrypt_stream(io.BytesIO(encrypted), PASSWORD, bounded_config)
        )
        == b"x" * 65
    )


def test_stream_with_header_but_no_data_is_truncated(config):
    encrypted_header = encrypt(b"", config=config)[:_HEADER_STRUCT.size]

    with pytest.raises(TruncatedStreamError):
        b"".join(
            decrypt_stream(io.BytesIO(encrypted_header), PASSWORD, config)
        )


@pytest.mark.parametrize("password", [None, 123, bytearray(b"password")])
def test_invalid_password_type_is_rejected(config, password):
    with pytest.raises(ValidationError, match="password"):
        b"".join(encrypt_stream(io.BytesIO(b"data"), password, config))

    with pytest.raises(ValidationError, match="password"):
        b"".join(decrypt_stream(io.BytesIO(b""), password, config))


def test_unencodable_password_is_rejected(config):
    with pytest.raises(ValidationError, match="UTF-8"):
        b"".join(encrypt_stream(io.BytesIO(b"data"), "\ud800", config))

    with pytest.raises(ValidationError, match="UTF-8"):
        b"".join(decrypt_stream(io.BytesIO(b""), "\ud800", config))


@pytest.mark.parametrize("stream", [None, object()])
def test_stream_without_read_method_is_rejected(config, stream):
    with pytest.raises(ValidationError, match="must have a 'read' method"):
        b"".join(encrypt_stream(stream, PASSWORD, config))

    with pytest.raises(ValidationError, match="must have a 'read' method"):
        b"".join(decrypt_stream(stream, PASSWORD, config))


def test_invalid_encryption_chunk_size_is_rejected(config):
    invalid_config = replace(config, CHUNK_SIZE=15)

    with pytest.raises(ValidationError, match="Invalid chunk size"):
        b"".join(encrypt_stream(io.BytesIO(b"data"), PASSWORD, invalid_config))


def test_stream_read_error_is_wrapped(config):
    read_error = OSError("disk error")

    class FailingStream(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            del size
            raise read_error

    with pytest.raises(CryptoFileError, match="I/O error") as encryption_error:
        b"".join(encrypt_stream(FailingStream(), PASSWORD, config))

    with pytest.raises(CryptoFileError, match="I/O error") as decryption_error:
        b"".join(decrypt_stream(FailingStream(), PASSWORD, config))

    assert encryption_error.value.__cause__ is read_error
    assert decryption_error.value.__cause__ is read_error


@pytest.mark.parametrize(
    "injected_error",
    [
        pytest.param(CryptoError("injected crypto error"), id="crypto"),
        pytest.param(
            ValidationError("injected validation error"), id="validation"
        ),
        pytest.param(
            AuthenticationError("injected authentication error"),
            id="authentication",
        ),
        pytest.param(RuntimeError("injected runtime error"), id="unexpected"),
    ],
)
def test_encrypt_stream_propagates_encrypt_errors_unchanged(
    config, monkeypatch, injected_error
):
    def fail_encrypt(*args, **kwargs):
        del args, kwargs
        raise injected_error

    monkeypatch.setattr(AESCipher, "encrypt", fail_encrypt)

    with pytest.raises(type(injected_error)) as error:
        b"".join(encrypt_stream(io.BytesIO(b"payload"), PASSWORD, config))

    assert error.value is injected_error


@pytest.mark.parametrize(
    "injected_error",
    [
        pytest.param(IntegrityError("injected integrity error"), id="integrity"),
        pytest.param(CryptoError("injected crypto error"), id="crypto"),
        pytest.param(ValidationError("injected validation error"), id="validation"),
        pytest.param(RuntimeError("injected runtime error"), id="unexpected"),
    ],
)
def test_decrypt_stream_propagates_decrypt_errors_unchanged(
    config, monkeypatch, injected_error
):
    encrypted = encrypt(b"authenticated data", config=config)

    def fail_decrypt(*args, **kwargs):
        del args, kwargs
        raise injected_error

    monkeypatch.setattr(AESCipher, "decrypt", fail_decrypt)

    with pytest.raises(type(injected_error)) as error:
        b"".join(decrypt_stream(io.BytesIO(encrypted), PASSWORD, config))

    assert error.value is injected_error


def test_decrypt_stream_rejects_non_crypto_default_config():
    with pytest.raises(ValidationError, match="default_config must be a Crypto"):
        b"".join(
            decrypt_stream(io.BytesIO(b""), PASSWORD, cast(Crypto, object()))
        )


def test_decrypt_stream_wraps_read_oserror_with_original_cause(config):
    read_error = OSError("injected read error")

    class FailingStream(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            del size
            raise read_error

    with pytest.raises(CryptoFileError) as error:
        b"".join(decrypt_stream(FailingStream(), PASSWORD, config))

    assert error.value.__cause__ is read_error


def test_decrypt_stream_wraps_record_read_oserror_with_original_cause(config):
    encrypted = encrypt(b"payload", config=config)
    read_error = OSError("injected record read error")

    class FailingStream(io.BytesIO):
        def __init__(self, data: bytes):
            super().__init__(data)
            self.read_calls = 0

        def read(self, size: int | None = -1) -> bytes:
            self.read_calls += 1
            if self.read_calls == 3:
                raise read_error
            return super().read(size)

    stream = FailingStream(encrypted)

    with pytest.raises(CryptoFileError) as error:
        b"".join(decrypt_stream(stream, PASSWORD, config))

    assert stream.read_calls == 3
    assert error.value.__cause__ is read_error


class ShortReadStream(io.BytesIO):
    def read(self, size: int | None = -1) -> bytes:
        if size is None or size < 0:
            return super().read(size)
        return super().read(min(size, 7))


def test_stream_round_trip_handles_short_reads(config):
    plaintext = b"partial reads must not split authenticated records" * 3
    encrypted = b"".join(
        encrypt_stream(ShortReadStream(plaintext), PASSWORD, config)
    )

    assert (
        b"".join(decrypt_stream(ShortReadStream(encrypted), PASSWORD, config))
        == plaintext
    )


@pytest.mark.parametrize(
    ("offset", "replacement"),
    [
        (5, b"t" * 16),
        (21, struct.pack(">I", 2)),
        (25, struct.pack(">I", 8 * 1024 + 8)),
        (29, struct.pack(">I", 2)),
        (33, struct.pack(">I", 31)),
        (37, b"m" * 4),
    ],
)
def test_modified_header_fields_are_rejected(config, offset, replacement):
    encrypted = bytearray(encrypt(b"x" * 64, config=config))
    encrypted[offset : offset + len(replacement)] = replacement

    with pytest.raises(IntegrityError):
        b"".join(decrypt_stream(io.BytesIO(encrypted), PASSWORD, config))


def test_changed_chunk_size_in_header_is_authenticated(config):
    encrypted = bytearray(encrypt(b"hello", config=config))
    assert encrypted[:4] == b"CRP1"
    encrypted[33:37] = struct.pack(">I", 64)

    with pytest.raises(IntegrityError):
        b"".join(decrypt_stream(io.BytesIO(encrypted), PASSWORD, config))


def test_crp1_record_authentication_includes_exact_header(config):
    plaintext = b"legacy"
    salt = b"s" * SALT_SIZE
    nonce_base = b"n" * 4
    header = struct.pack(
        ">4sB16sIIII4s",
        b"CRP1",
        0,
        salt,
        config.TIME_COST,
        config.MEMORY_COST,
        config.PARALLELISM,
        config.CHUNK_SIZE,
        nonce_base,
    )
    key = PasswordDerivator(
        length=32,
        memory_cost=config.MEMORY_COST,
        time_cost=config.TIME_COST,
        parallelism=config.PARALLELISM,
        profile=KDFProfile.TEST,
    ).derive(PASSWORD.encode("utf-8"), salt)
    aad = _record_aad(header, 0, 0x01, len(plaintext))
    ciphertext = AESCipher().encrypt(
        key,
        nonce_base + b"\x00" * 8,
        plaintext,
        associated_data=aad,
    )

    assert (
        b"".join(
            decrypt_stream(io.BytesIO(header + ciphertext), PASSWORD, config)
        )
        == plaintext
    )


def test_crp1_uses_nfc_password_normalization(config):
    password = "cafe\u0301"
    salt = b"s" * SALT_SIZE
    nonce_base = b"n" * 4
    header = struct.pack(
        ">4sB16sIIII4s",
        b"CRP1",
        0,
        salt,
        config.TIME_COST,
        config.MEMORY_COST,
        config.PARALLELISM,
        config.CHUNK_SIZE,
        nonce_base,
    )
    key = PasswordDerivator(
        length=32,
        memory_cost=config.MEMORY_COST,
        time_cost=config.TIME_COST,
        parallelism=config.PARALLELISM,
        profile=KDFProfile.TEST,
    ).derive(prepare_password(password), salt)
    ciphertext = AESCipher().encrypt(
        key,
        nonce_base + b"\x00" * 8,
        b"legacy",
        associated_data=_record_aad(header, 0, 0x01, 6),
    )

    assert (
        b"".join(
            decrypt_stream(io.BytesIO(header + ciphertext), password, config)
        )
        == b"legacy"
    )
    assert (
        b"".join(
            decrypt_stream(
                io.BytesIO(header + ciphertext), "caf\u00e9", config
            )
        )
        == b"legacy"
    )


@pytest.mark.parametrize("invalid_read", [None, "", []])
def test_non_bytes_stream_read_results_are_rejected(config, invalid_read):
    class InvalidReadStream:
        def read(self, size: int | None = -1) -> object:
            del size
            return invalid_read

    with pytest.raises(ValidationError, match="stream must return bytes"):
        b"".join(
            encrypt_stream(
                cast(BinaryIO, InvalidReadStream()), PASSWORD, config
            )
        )

    encrypted_header = encrypt(b"", config=config)[:_HEADER_STRUCT.size]

    class InvalidBodyStream:
        def __init__(self):
            self.stream = io.BytesIO(encrypted_header)

        def read(self, size: int | None = -1) -> object:
            if self.stream.tell() == len(encrypted_header):
                return invalid_read
            return self.stream.read(size)

    with pytest.raises(ValidationError, match="stream must return bytes"):
        b"".join(
            decrypt_stream(
                cast(BinaryIO, InvalidBodyStream()),
                PASSWORD,
                config,
            )
        )


def test_empty_password_is_rejected(config):
    with pytest.raises(ValidationError, match="password must not be empty"):
        b"".join(encrypt_stream(io.BytesIO(b"secret"), "", config))

    encrypted = encrypt(b"secret", config=config)
    with pytest.raises(ValidationError, match="password must not be empty"):
        b"".join(decrypt_stream(io.BytesIO(encrypted), "", config))


@pytest.mark.parametrize("offset", [41, 41 + 48, 41 + 2 * 48])
def test_modified_ciphertext_in_each_record_is_rejected(config, offset):
    encrypted = bytearray(encrypt(b"x" * 70, config=config))
    encrypted[offset] ^= 1

    with pytest.raises(IntegrityError):
        b"".join(decrypt_stream(io.BytesIO(encrypted), PASSWORD, config))


def test_reordered_records_are_rejected(config):
    encrypted = encrypt(b"x" * 64, config=config)
    header, first, second = (
        encrypted[:41],
        encrypted[41:89],
        encrypted[89:137],
    )

    with pytest.raises(IntegrityError):
        b"".join(
            decrypt_stream(
                io.BytesIO(header + second + first), PASSWORD, config
            )
        )


@pytest.mark.parametrize("operation", ["duplicate", "delete"])
def test_duplicated_or_deleted_record_is_rejected(config, operation):
    encrypted = encrypt(b"x" * 96, config=config)
    header = encrypted[:41]
    records = [
        encrypted[offset : offset + 48]
        for offset in range(41, len(encrypted), 48)
    ]

    if operation == "duplicate":
        tampered = header + records[0] + records[0] + b"".join(records[1:])
    else:
        tampered = header + records[0] + b"".join(records[2:])

    with pytest.raises(IntegrityError):
        b"".join(decrypt_stream(io.BytesIO(tampered), PASSWORD, config))


def test_trailing_bytes_after_final_record_are_rejected(config):
    encrypted = encrypt(b"secret", config=config)

    with pytest.raises(IntegrityError):
        b"".join(
            decrypt_stream(io.BytesIO(encrypted + b"\x00"), PASSWORD, config)
        )


@pytest.mark.parametrize("truncated_size", range(1, 16))
def test_truncated_authentication_tag_is_rejected(config, truncated_size):
    encrypted_header = encrypt(b"", config=config)[:_HEADER_STRUCT.size]

    with pytest.raises(IntegrityError):
        b"".join(
            decrypt_stream(
                io.BytesIO(encrypted_header + b"\x00" * truncated_size),
                PASSWORD,
                config,
            )
        )


def test_stream_round_trip_handles_fragmented_header_and_records(config):
    class FragmentedStream(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            if size is None or size < 0:
                return super().read(size)
            return super().read(1)

    plaintext = b"fragmented stream " * 100
    encrypted = encrypt(plaintext, config=config)

    assert (
        b"".join(decrypt_stream(FragmentedStream(encrypted), PASSWORD, config))
        == plaintext
    )


def test_nonblocking_stream_read_error_is_wrapped(config):
    class NonBlockingStream:
        def read(self, size: int | None = -1) -> bytes:
            del size
            raise BlockingIOError("temporarily unavailable")

    with pytest.raises(CryptoFileError, match="I/O error"):
        b"".join(
            encrypt_stream(cast(BinaryIO, NonBlockingStream()), PASSWORD, config)
        )

    with pytest.raises(CryptoFileError, match="I/O error"):
        b"".join(
            decrypt_stream(cast(BinaryIO, NonBlockingStream()), PASSWORD, config)
        )


def test_crp1_counter_boundary_metadata_is_packed_exactly():
    header = b"CRP1" + bytes(37)
    aad = _record_aad(header, (1 << 64) - 1, 0x01, 0)
    assert aad[-13:] == struct.pack(">QBI", (1 << 64) - 1, 0x01, 0)


def test_crp1_counter_overflow_is_rejected():
    with pytest.raises(struct.error):
        _record_aad(b"CRP1" + bytes(37), 1 << 64, 0x01, 0)


def test_large_stream_round_trip_is_fragmented_and_complete(config):
    plaintext = bytes(range(256)) * 16384
    encrypted = b"".join(
        encrypt_stream(
            io.BytesIO(plaintext),
            PASSWORD,
            replace(config, CHUNK_SIZE=1024),
        )
    )

    decrypted = b"".join(
        decrypt_stream(
            ShortReadStream(encrypted),
            PASSWORD,
            replace(config, CHUNK_SIZE=1024),
        )
    )
    assert decrypted == plaintext
