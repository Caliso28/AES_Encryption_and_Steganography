import base64
import secrets
from unittest.mock import Mock

import pytest

from authentification.exceptions import KeyFileIOError, KeyFileStateError
from authentification.key_file import KeyFile
from config import Crypto, KeyFileConfig, KDFProfile
from crypto.aes_cipher import AESCipher
from crypto.encryption_key_derivator import EncryptionKeyDerivator
from crypto.encryption_orchestrator import EncryptionOrchestrator
from crypto.exceptions import (
    IntegrityError,
    UnsupportedVersionError,
    ValidationError,
)
from crypto.password_derivator import PasswordDerivator

PASSWORD = "test passphrase"


def _make_orchestrator(config: Crypto | None = None):
    return EncryptionOrchestrator(
        EncryptionKeyDerivator(
            PasswordDerivator(
                memory_cost=8 * 1024,
                time_cost=1,
                parallelism=1,
                profile=KDFProfile.TEST,
            )
        ),
        AESCipher(),
        config=config,
    )


@pytest.fixture
def orchestrator():
    return _make_orchestrator()


def test_encrypt_then_decrypt_recovers_original_data(orchestrator):
    data = b"message a chiffrer"

    encrypted = orchestrator.encrypt(PASSWORD, data)

    assert orchestrator.decrypt(PASSWORD, encrypted) == data


@pytest.mark.parametrize("length", [16, 24, 31, 33])
def test_constructor_rejects_password_derivators_not_producing_32_bytes(
    length,
):
    derivator = PasswordDerivator(
        length=length,
        memory_cost=8 * 1024,
        time_cost=1,
        parallelism=1,
        profile=KDFProfile.TEST,
    )

    with pytest.raises(ValidationError, match="exactly 32-byte"):
        EncryptionOrchestrator(
            EncryptionKeyDerivator(derivator),
            AESCipher(),
        )


def test_constructor_rejects_password_derivators_without_metadata():
    class MinimalPasswordDerivator:
        length = 32

        def derive(self, password, salt):
            del password, salt
            return b"k" * 32

    key_derivator = EncryptionKeyDerivator(MinimalPasswordDerivator())

    with pytest.raises(ValidationError, match="metadata properties"):
        EncryptionOrchestrator(key_derivator, AESCipher())


@pytest.mark.parametrize("aes_cipher", [object(), Mock(encrypt=None, decrypt=None)])
def test_constructor_rejects_invalid_aes_cipher_dependencies(aes_cipher):
    key_derivator = EncryptionKeyDerivator(
        PasswordDerivator(
            memory_cost=8 * 1024,
            time_cost=1,
            parallelism=1,
            profile=KDFProfile.TEST,
        )
    )

    with pytest.raises(ValidationError, match="AES cipher"):
        EncryptionOrchestrator(key_derivator, aes_cipher)


@pytest.mark.parametrize(
    "dependency", ["key_derivator", "password_derivator", "aes_cipher"]
)
def test_orchestrator_dependency_references_cannot_be_replaced(
    orchestrator, dependency
):
    with pytest.raises(AttributeError):
        setattr(orchestrator, dependency, object())


def test_wrong_password_raises_integrity_error(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"secret")

    with pytest.raises(IntegrityError):
        orchestrator.decrypt("wrong passphrase", encrypted)


def test_modified_ciphertext_raises_value_error(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"secret")
    ciphertext = bytearray(base64.b64decode(encrypted["ciphertext"]))
    ciphertext[0] ^= 1
    encrypted["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")

    with pytest.raises(IntegrityError):
        orchestrator.decrypt(PASSWORD, encrypted)


def test_modified_salt_raises_value_error(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"secret")
    salt = bytearray(base64.b64decode(encrypted["salt"]))
    salt[0] ^= 1
    encrypted["salt"] = base64.b64encode(salt).decode("ascii")

    with pytest.raises(IntegrityError):
        orchestrator.decrypt(PASSWORD, encrypted)


def test_modified_nonce_raises_value_error(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"secret")
    nonce = bytearray(base64.b64decode(encrypted["nonce"]))
    nonce[0] ^= 1
    encrypted["nonce"] = base64.b64encode(nonce).decode("ascii")

    with pytest.raises(IntegrityError):
        orchestrator.decrypt(PASSWORD, encrypted)


def test_empty_data_round_trips(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"")

    assert orchestrator.decrypt(PASSWORD, encrypted) == b""


def test_large_data_round_trips(orchestrator):
    data = secrets.token_bytes(10 * 1024 * 1024)

    encrypted = orchestrator.encrypt(PASSWORD, data)

    assert orchestrator.decrypt(PASSWORD, encrypted) == data


def test_encrypt_returns_expected_fields(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")

    assert set(encrypted) == {
        "version",
        "algorithm",
        "kdf",
        "password_encoding",
        "password_normalization",
        "requires_key_file",
        "salt",
        "nonce",
        "ciphertext",
    }
    assert encrypted["version"] == 1
    assert encrypted["algorithm"] == "AES-GCM"
    assert encrypted["kdf"] == {
        "algorithm": "Argon2id",
        "length": 32,
        "memory_cost": 8 * 1024,
        "time_cost": 1,
        "parallelism": 1,
    }
    assert encrypted["password_normalization"] == "NFC"
    assert encrypted["requires_key_file"] is False


@pytest.mark.parametrize("field", ["salt", "nonce", "ciphertext"])
def test_encrypt_fields_are_valid_base64(orchestrator, field):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")

    assert isinstance(base64.b64decode(encrypted[field], validate=True), bytes)


def test_encryptions_with_same_inputs_are_different(orchestrator):
    first = orchestrator.encrypt(PASSWORD, b"same data")
    second = orchestrator.encrypt(PASSWORD, b"same data")

    assert first["salt"] != second["salt"]
    assert first["nonce"] != second["nonce"]
    assert first != second


@pytest.mark.parametrize("field", ["salt", "nonce", "ciphertext"])
def test_missing_encrypted_field_is_rejected(orchestrator, field):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    del encrypted[field]

    with pytest.raises(ValidationError, match="fields.*missing"):
        orchestrator.decrypt(PASSWORD, encrypted)


@pytest.mark.parametrize("malformed", ["%%%", "not base64!", "a"])
def test_malformed_base64_is_rejected(orchestrator, malformed):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    encrypted["ciphertext"] = malformed

    with pytest.raises(ValidationError, match="invalid Base64 encoding"):
        orchestrator.decrypt(PASSWORD, encrypted)


def test_non_string_base64_field_is_rejected(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    encrypted["salt"] = b"not a string"

    with pytest.raises(ValidationError, match="must be in Base64"):
        orchestrator.decrypt(PASSWORD, encrypted)


def test_non_dictionary_encrypted_data_is_rejected(orchestrator):
    with pytest.raises(ValidationError, match="dictionary"):
        orchestrator.decrypt(PASSWORD, ["not", "a", "dictionary"])


@pytest.mark.parametrize("password", [None, 123, b"password"])
def test_invalid_password_type_raises_validation_error(orchestrator, password):
    with pytest.raises(ValidationError, match="password"):
        orchestrator.encrypt(password, b"data")


def test_empty_password_is_rejected(orchestrator):
    with pytest.raises(ValidationError, match="password must not be empty"):
        orchestrator.encrypt("", b"data")


def test_invalid_data_type_raises_validation_error(orchestrator):
    with pytest.raises(ValidationError, match="byte.*type"):
        orchestrator.encrypt(PASSWORD, "not bytes")


def test_unencodable_password_raises_validation_error(orchestrator):
    with pytest.raises(ValidationError, match="UTF-8"):
        orchestrator.encrypt("\ud800", b"data")


def test_equivalent_nfc_password_representations_decrypt(orchestrator):
    encrypted = orchestrator.encrypt("caf\u00e9", b"secret")

    assert orchestrator.decrypt("cafe\u0301", encrypted) == b"secret"


@pytest.mark.parametrize(
    ("encryption_password", "decryption_password"),
    [
        ("caf\u00e9", "caf\u00e9"),
        ("cafe\u0301", "cafe\u0301"),
        ("caf\u00e9", "cafe\u0301"),
        ("cafe\u0301", "caf\u00e9"),
    ],
)
def test_versioned_records_normalize_unicode_passwords(
    orchestrator, encryption_password, decryption_password
):
    encrypted = orchestrator.encrypt(encryption_password, b"Unicode password")

    assert (
        orchestrator.decrypt(decryption_password, encrypted)
        == b"Unicode password"
    )


def test_unversioned_data_is_rejected(orchestrator):
    encrypted = {
        "salt": base64.b64encode(b"s" * 16).decode("ascii"),
        "nonce": base64.b64encode(b"n" * 12).decode("ascii"),
        "ciphertext": base64.b64encode(b"ciphertext").decode("ascii"),
    }

    with pytest.raises(ValidationError, match="fields.*missing"):
        orchestrator.decrypt(PASSWORD, encrypted)


def test_unknown_format_version_raises(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    encrypted["version"] = 2

    with pytest.raises(UnsupportedVersionError, match="version: 2"):
        orchestrator.decrypt(PASSWORD, encrypted)


def test_modified_algorithm_metadata_is_rejected(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    encrypted["algorithm"] = "AES-CBC"

    with pytest.raises(ValidationError, match="algorithm"):
        orchestrator.decrypt(PASSWORD, encrypted)


def test_recorded_kdf_parameters_are_used_for_decryption(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    replacement = EncryptionOrchestrator(
        EncryptionKeyDerivator(
            PasswordDerivator(
                memory_cost=16 * 1024,
                time_cost=1,
                parallelism=1,
                profile=KDFProfile.TEST,
            )
        ),
        AESCipher(),
    )

    assert replacement.decrypt(PASSWORD, encrypted) == b"data"


def test_weak_kdf_metadata_requires_test_profile(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    production_orchestrator = EncryptionOrchestrator(
        EncryptionKeyDerivator(PasswordDerivator()),
        AESCipher(),
    )

    with pytest.raises(ValidationError, match="below the production minimums"):
        production_orchestrator.decrypt(PASSWORD, encrypted)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("salt", b"s" * 12, "Invalid salt length."),
        ("nonce", b"n" * 11, "Invalid nonce length."),
        ("ciphertext", b"c" * 15, "Ciphertext is too short."),
    ],
)
def test_invalid_component_lengths_are_rejected_before_key_derivation(
    orchestrator, monkeypatch, field, value, message
):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    encrypted[field] = base64.b64encode(value).decode("ascii")
    derive = Mock()
    monkeypatch.setattr(
        type(orchestrator.password_derivator), "derive", derive
    )

    with pytest.raises(ValidationError) as error:
        orchestrator.decrypt(PASSWORD, encrypted)

    assert str(error.value) == message
    derive.assert_not_called()


def test_non_32_byte_recorded_kdf_length_is_rejected_before_derivation(
    orchestrator, monkeypatch
):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    encrypted["kdf"]["length"] = 24
    derive = Mock()
    monkeypatch.setattr(
        type(orchestrator.password_derivator), "derive", derive
    )

    with pytest.raises(ValidationError, match="exactly 32 bytes"):
        orchestrator.decrypt(PASSWORD, encrypted)

    derive.assert_not_called()


def test_unexpected_key_derivation_error_is_wrapped(orchestrator, monkeypatch):
    def fail_derive(*args, **kwargs):
        raise RuntimeError("private dependency detail")

    monkeypatch.setattr(
        type(orchestrator.password_derivator), "derive", fail_derive
    )

    with pytest.raises(ValidationError) as error:
        orchestrator.encrypt(PASSWORD, b"data")

    assert isinstance(error.value.__cause__, RuntimeError)
    assert "private dependency detail" not in str(error.value)


def test_encryption_key_derivator_error_is_wrapped_during_encrypt(
    orchestrator, monkeypatch
):
    error = RuntimeError("private dependency detail")

    def fail_derive(*args, **kwargs):
        raise error

    monkeypatch.setattr(EncryptionKeyDerivator, "derive", fail_derive)

    with pytest.raises(ValidationError) as raised:
        orchestrator.encrypt(PASSWORD, b"data")

    assert raised.value.__cause__ is error
    assert "private dependency detail" not in str(raised.value)


def test_recorded_kdf_parameters_match_parameters_used_by_argon2id(
    orchestrator, monkeypatch
):
    used_parameters = {}

    class RecordingArgon2id:
        def __init__(
            self, *, salt, length, iterations, lanes, memory_cost
        ):
            used_parameters.update(
                salt=salt,
                length=length,
                iterations=iterations,
                lanes=lanes,
                memory_cost=memory_cost,
            )

        def derive(self, password):
            del password
            return b"k" * used_parameters["length"]

    monkeypatch.setattr(
        "crypto.password_derivator.Argon2id", RecordingArgon2id
    )

    encrypted = orchestrator.encrypt(PASSWORD, b"data")

    assert encrypted["kdf"] == {
        "algorithm": "Argon2id",
        "length": used_parameters["length"],
        "memory_cost": used_parameters["memory_cost"],
        "time_cost": used_parameters["iterations"],
        "parallelism": used_parameters["lanes"],
    }


def test_unexpected_aes_decryption_error_is_wrapped(orchestrator, monkeypatch):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")

    def fail_decrypt(*args, **kwargs):
        raise RuntimeError("private dependency detail")

    monkeypatch.setattr(orchestrator.aes_cipher, "decrypt", fail_decrypt)

    with pytest.raises(IntegrityError) as error:
        orchestrator.decrypt(PASSWORD, encrypted)

    assert isinstance(error.value.__cause__, RuntimeError)
    assert "private dependency detail" not in str(error.value)


def test_same_nonce_is_allowed_for_different_keys_without_retaining_keys(
    orchestrator, monkeypatch
):
    fixed_values = {
        16: iter([b"s" * 16, b"t" * 16]),
        12: iter([b"n" * 12, b"n" * 12]),
    }

    def fake_token_bytes(size):
        return next(fixed_values[size])

    monkeypatch.setattr(
        "crypto.encryption_orchestrator.secrets.token_bytes", fake_token_bytes
    )

    first = orchestrator.encrypt(PASSWORD, b"first")
    second = orchestrator.encrypt(PASSWORD, b"second")

    assert first["salt"] != second["salt"]
    assert first["nonce"] == second["nonce"]
    assert not hasattr(orchestrator, "used_nonces_by_key")
    assert orchestrator.decrypt(PASSWORD, first) == b"first"
    assert orchestrator.decrypt(PASSWORD, second) == b"second"


def test_extra_fields_are_ignored_during_decrypt(orchestrator):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")
    encrypted["debug"] = "ignored"

    assert orchestrator.decrypt(PASSWORD, encrypted) == b"data"


def test_unexpected_aes_encrypt_error_is_wrapped(orchestrator, monkeypatch):
    def fail_encrypt(*args, **kwargs):
        raise RuntimeError("private dependency detail")

    monkeypatch.setattr(orchestrator.aes_cipher, "encrypt", fail_encrypt)

    with pytest.raises(ValidationError) as error:
        orchestrator.encrypt(PASSWORD, b"data")

    assert isinstance(error.value.__cause__, RuntimeError)
    assert "private dependency detail" not in str(error.value)


def test_unexpected_key_derivation_error_is_wrapped_on_decrypt(
    orchestrator, monkeypatch
):
    encrypted = orchestrator.encrypt(PASSWORD, b"data")

    def fail_derive(*args, **kwargs):
        raise RuntimeError("private dependency detail")

    monkeypatch.setattr(
        type(orchestrator.password_derivator), "derive", fail_derive
    )

    with pytest.raises(ValidationError) as error:
        orchestrator.decrypt(PASSWORD, encrypted)

    assert isinstance(error.value.__cause__, RuntimeError)
    assert "private dependency detail" not in str(error.value)


def test_encrypt_and_decrypt_with_explicit_key_file(orchestrator, tmp_path):
    key_file = KeyFile.generate(tmp_path / "key.bin")

    encrypted = orchestrator.encrypt(PASSWORD, b"key file data", key_file)

    assert encrypted["requires_key_file"] is True
    assert orchestrator.decrypt(PASSWORD, encrypted, key_file) == b"key file data"
    assert not key_file.is_closed
    key_file.close()


def test_encrypt_and_decrypt_with_configured_key_file(
    orchestrator, tmp_path, monkeypatch
):
    path = tmp_path / "configured.bin"
    key_file = KeyFile.generate(path)
    key_file.close()
    orchestrator = _make_orchestrator(
        Crypto(KEY_FILE_CONFIG=KeyFileConfig(enabled=True, path=path))
    )

    encrypted = orchestrator.encrypt(PASSWORD, b"configured")

    assert encrypted["requires_key_file"] is True
    assert orchestrator.decrypt(PASSWORD, encrypted) == b"configured"


def test_explicit_none_disables_enabled_key_file_config(
    orchestrator, tmp_path, monkeypatch
):
    path = tmp_path / "configured.bin"
    KeyFile.generate(path).close()
    orchestrator = _make_orchestrator(
        Crypto(KEY_FILE_CONFIG=KeyFileConfig(enabled=True, path=path))
    )

    encrypted = orchestrator.encrypt(PASSWORD, b"no key", key_file=None)

    assert encrypted["requires_key_file"] is False


def test_decrypt_without_key_ignores_enabled_config_when_not_required(
    orchestrator, tmp_path, monkeypatch
):
    encrypted = orchestrator.encrypt(PASSWORD, b"no key")
    path = tmp_path / "configured.bin"
    KeyFile.generate(path).close()
    orchestrator = _make_orchestrator(
        Crypto(KEY_FILE_CONFIG=KeyFileConfig(enabled=True, path=path))
    )

    assert orchestrator.decrypt(PASSWORD, encrypted) == b"no key"


def test_required_key_file_must_be_available(orchestrator, tmp_path):
    key_file = KeyFile.generate(tmp_path / "key.bin")
    encrypted = orchestrator.encrypt(PASSWORD, b"secret", key_file)
    key_file.close()

    with pytest.raises(ValidationError, match="key file is required"):
        orchestrator.decrypt(PASSWORD, encrypted, key_file=None)


def test_explicit_key_is_rejected_when_record_does_not_require_it(
    orchestrator, tmp_path
):
    encrypted = orchestrator.encrypt(PASSWORD, b"secret")
    key_file = KeyFile.generate(tmp_path / "key.bin")

    with pytest.raises(ValidationError, match="not allowed"):
        orchestrator.decrypt(PASSWORD, encrypted, key_file)

    assert not key_file.is_closed
    key_file.close()


def test_incorrect_key_file_fails_integrity(orchestrator, tmp_path):
    first = KeyFile.generate(tmp_path / "first.bin")
    second = KeyFile.generate(tmp_path / "second.bin")
    encrypted = orchestrator.encrypt(PASSWORD, b"secret", first)

    with pytest.raises(IntegrityError):
        orchestrator.decrypt(PASSWORD, encrypted, second)

    assert not first.is_closed
    assert not second.is_closed
    first.close()
    second.close()


def test_requires_key_file_metadata_is_authenticated(
    orchestrator, tmp_path
):
    key_file = KeyFile.generate(tmp_path / "key.bin")
    encrypted = orchestrator.encrypt(PASSWORD, b"secret")
    encrypted["requires_key_file"] = True

    with pytest.raises(IntegrityError):
        orchestrator.decrypt(PASSWORD, encrypted, key_file)
    key_file.close()


@pytest.mark.parametrize("value", [0, 1, None, "true", [], {}])
def test_requires_key_file_must_be_a_real_boolean(orchestrator, value):
    encrypted = orchestrator.encrypt(PASSWORD, b"secret")
    encrypted["requires_key_file"] = value

    with pytest.raises(ValidationError, match="boolean"):
        orchestrator.decrypt(PASSWORD, encrypted)


def test_loaded_key_files_are_closed_on_success_and_error(
    orchestrator, tmp_path, monkeypatch
):
    path = tmp_path / "owned.bin"
    key_file = KeyFile.generate(path)
    key_file.close()
    orchestrator = _make_orchestrator(
        Crypto(KEY_FILE_CONFIG=KeyFileConfig(enabled=True, path=path))
    )
    loaded = []
    original_load = KeyFile.load

    def load_and_track(_path):
        result = original_load(_path)
        loaded.append(result)
        return result

    monkeypatch.setattr(KeyFile, "load", load_and_track)
    encrypted = orchestrator.encrypt(PASSWORD, b"success")

    assert loaded[0].is_closed
    assert orchestrator.decrypt(PASSWORD, encrypted) == b"success"
    assert loaded[1].is_closed


def test_loaded_key_file_is_closed_after_derivation_failure(
    orchestrator, tmp_path, monkeypatch
):
    path = tmp_path / "owned.bin"
    KeyFile.generate(path).close()
    orchestrator = _make_orchestrator(
        Crypto(KEY_FILE_CONFIG=KeyFileConfig(enabled=True, path=path))
    )
    loaded = []
    original_load = KeyFile.load

    def load_and_track(_path):
        result = original_load(_path)
        loaded.append(result)
        return result

    def fail_derive(*args, **kwargs):
        raise RuntimeError("derivation failed")

    monkeypatch.setattr(KeyFile, "load", load_and_track)
    monkeypatch.setattr(EncryptionKeyDerivator, "derive", fail_derive)

    with pytest.raises(ValidationError, match="Failure to validate or encrypt"):
        orchestrator.encrypt(PASSWORD, b"secret")

    assert len(loaded) == 1
    assert loaded[0].is_closed


def test_loaded_key_file_is_closed_after_key_file_state_error(
    orchestrator, tmp_path, monkeypatch
):
    path = tmp_path / "owned.bin"
    KeyFile.generate(path).close()
    orchestrator = _make_orchestrator(
        Crypto(KEY_FILE_CONFIG=KeyFileConfig(enabled=True, path=path))
    )
    loaded = []
    original_load = KeyFile.load

    def load_and_track(_path):
        result = original_load(_path)
        loaded.append(result)
        return result

    error = KeyFileStateError("key file state failed")

    def fail_derive(*args, **kwargs):
        raise error

    monkeypatch.setattr(KeyFile, "load", load_and_track)
    monkeypatch.setattr(EncryptionKeyDerivator, "derive", fail_derive)

    with pytest.raises(KeyFileStateError) as raised:
        orchestrator.encrypt(PASSWORD, b"secret")

    assert raised.value is error
    assert len(loaded) == 1
    assert loaded[0].is_closed


def test_key_file_load_exception_is_not_masked(
    orchestrator, monkeypatch
):
    orchestrator = _make_orchestrator(
        Crypto(
            KEY_FILE_CONFIG=KeyFileConfig(
                enabled=True, path="missing.bin"
            )
        )
    )

    error = KeyFileIOError("key file access failed")

    def fail_load(_path):
        raise error

    monkeypatch.setattr(KeyFile, "load", fail_load)
    with pytest.raises(KeyFileIOError) as raised:
        orchestrator.encrypt(PASSWORD, b"secret")

    assert raised.value is error


def test_loaded_key_file_is_closed_after_integrity_failure(
    orchestrator, tmp_path, monkeypatch
):
    path = tmp_path / "owned.bin"
    KeyFile.generate(path).close()
    orchestrator = _make_orchestrator(
        Crypto(KEY_FILE_CONFIG=KeyFileConfig(enabled=True, path=path))
    )
    loaded = []
    original_load = KeyFile.load

    def load_and_track(_path):
        result = original_load(_path)
        loaded.append(result)
        return result

    monkeypatch.setattr(KeyFile, "load", load_and_track)
    encrypted = orchestrator.encrypt(PASSWORD, b"secret")

    with pytest.raises(IntegrityError):
        orchestrator.decrypt("wrong password", encrypted)

    assert len(loaded) == 2
    assert loaded[1].is_closed


def test_closed_explicit_key_file_error_is_not_wrapped(
    orchestrator, tmp_path
):
    key_file = KeyFile.generate(tmp_path / "closed.bin")
    key_file.close()

    with pytest.raises(KeyFileStateError, match="closed"):
        orchestrator.encrypt(PASSWORD, b"secret", key_file)

    assert key_file.is_closed


def test_closed_explicit_key_file_error_is_not_wrapped_on_decrypt(
    orchestrator, tmp_path
):
    key_file = KeyFile.generate(tmp_path / "closed.bin")
    encrypted = orchestrator.encrypt(PASSWORD, b"secret", key_file)
    key_file.close()

    with pytest.raises(KeyFileStateError, match="closed"):
        orchestrator.decrypt(PASSWORD, encrypted, key_file)

    assert key_file.is_closed


@pytest.mark.parametrize("operation", ["encrypt", "decrypt"])
def test_explicit_key_file_is_not_closed_after_derivation_failure(
    orchestrator, tmp_path, monkeypatch, operation
):
    key_file = KeyFile.generate(tmp_path / "explicit.bin")
    encrypted = orchestrator.encrypt(PASSWORD, b"secret", key_file)

    def fail_derive(*args, **kwargs):
        raise RuntimeError("derivation failed")

    monkeypatch.setattr(EncryptionKeyDerivator, "derive", fail_derive)

    with pytest.raises(ValidationError):
        if operation == "encrypt":
            orchestrator.encrypt(PASSWORD, b"secret", key_file)
        else:
            orchestrator.decrypt(PASSWORD, encrypted, key_file)

    assert not key_file.is_closed
    key_file.close()


@pytest.mark.parametrize("invalid", [object(), "key.bin", 123, b"key"])
def test_explicit_key_file_must_be_a_key_file_object(orchestrator, invalid):
    with pytest.raises(ValidationError, match="KeyFile object"):
        orchestrator.encrypt(PASSWORD, b"secret", invalid)
