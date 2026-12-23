from typing import cast
from unittest.mock import Mock

import pytest

from authentification.exceptions import KeyFileStateError
from authentification.key_file import KeyFile
from config import SALT_SIZE
from crypto.encryption_key_derivator import EncryptionKeyDerivator
from crypto.exceptions import KDFBusyError, ValidationError
from crypto.key_derivator import KeyDerivator
from crypto.password_derivator import PasswordDerivator

PASSWORD_BYTES = b"secret passphrase"
RAW_PASSWORD_BYTES = b"\xff\x00raw-password"
SALT = bytes(range(SALT_SIZE))
PASSWORD_SECRET = b"p" * 32
KEY_FILE_SECRET = b"k" * 32
FINAL_KEY = b"f" * 32


class StubPasswordDerivator:
    length = 32

    def __init__(self, result=PASSWORD_SECRET, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def derive(self, password, salt):
        self.calls.append((password, salt))
        if self.error is not None:
            raise self.error
        return self.result


class StubKeyDerivator:
    def __init__(self, result=FINAL_KEY, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def derive(self, password_secret, key_file_secret, salt):
        self.calls.append((password_secret, key_file_secret, salt))
        if self.error is not None:
            raise self.error
        return self.result


def test_missing_dependencies_are_created_automatically():
    derivator = EncryptionKeyDerivator()

    assert isinstance(derivator.password_derivator, PasswordDerivator)
    assert derivator.password_derivator.length == 32
    assert isinstance(derivator.key_derivator, KeyDerivator)


@pytest.mark.parametrize(
    ("password_derivator", "key_derivator"),
    [
        (StubPasswordDerivator(), None),
        (None, StubKeyDerivator()),
        (StubPasswordDerivator(), StubKeyDerivator()),
    ],
)
def test_dependencies_can_be_injected_independently(
    password_derivator, key_derivator
):
    derivator = EncryptionKeyDerivator(
        password_derivator=password_derivator,
        key_derivator=key_derivator,
    )

    if password_derivator is not None:
        assert derivator.password_derivator is password_derivator
    else:
        assert isinstance(derivator.password_derivator, PasswordDerivator)
    if key_derivator is not None:
        assert derivator.key_derivator is key_derivator
    else:
        assert isinstance(derivator.key_derivator, KeyDerivator)


@pytest.mark.parametrize(
    ("password_derivator", "key_derivator"),
    [(object(), None), (StubPasswordDerivator(), object())],
)
def test_invalid_dependencies_are_rejected(
    password_derivator, key_derivator
):
    with pytest.raises(ValidationError):
        EncryptionKeyDerivator(password_derivator, key_derivator)


def test_password_derivator_with_wrong_configured_length_is_rejected():
    derivator = StubPasswordDerivator()
    derivator.length = 31

    with pytest.raises(ValidationError, match="32-byte secrets"):
        EncryptionKeyDerivator(password_derivator=derivator)


def test_derives_without_a_key_file():
    password_derivator = StubPasswordDerivator()
    key_derivator = StubKeyDerivator()
    derivator = EncryptionKeyDerivator(password_derivator, key_derivator)

    result = derivator.derive(PASSWORD_BYTES, SALT)

    assert result == PASSWORD_SECRET
    assert len(result) == 32
    assert password_derivator.calls == [(PASSWORD_BYTES, SALT)]
    assert key_derivator.calls == []


def test_derives_with_key_file_secret_once():
    password_derivator = StubPasswordDerivator()
    key_derivator = StubKeyDerivator()
    key_file = Mock()
    key_file._get_secret.return_value = KEY_FILE_SECRET
    derivator = EncryptionKeyDerivator(password_derivator, key_derivator)

    result = derivator.derive(PASSWORD_BYTES, SALT, key_file=key_file)

    assert result == FINAL_KEY
    key_file._get_secret.assert_called_once_with()
    assert key_derivator.calls == [
        (PASSWORD_SECRET, KEY_FILE_SECRET, SALT)
    ]


def test_key_derivator_error_is_propagated_unchanged():
    unexpected_error = RuntimeError("unexpected key derivator error")
    key_derivator = StubKeyDerivator(error=unexpected_error)
    key_file = Mock()
    key_file._get_secret.return_value = KEY_FILE_SECRET
    derivator = EncryptionKeyDerivator(
        StubPasswordDerivator(), key_derivator
    )

    with pytest.raises(RuntimeError) as error:
        derivator.derive(PASSWORD_BYTES, SALT, key_file=key_file)

    assert error.value is unexpected_error


def test_key_file_error_is_propagated_unchanged():
    unexpected_error = RuntimeError("unexpected key file error")
    key_file = Mock()
    key_file._get_secret.side_effect = unexpected_error
    derivator = EncryptionKeyDerivator(
        StubPasswordDerivator(), StubKeyDerivator()
    )

    with pytest.raises(RuntimeError) as error:
        derivator.derive(PASSWORD_BYTES, SALT, key_file=key_file)

    assert error.value is unexpected_error


def test_per_call_password_derivator_does_not_replace_instance_dependency():
    configured_derivator = StubPasswordDerivator()
    temporary_derivator = StubPasswordDerivator(b"t" * 32)
    derivator = EncryptionKeyDerivator(configured_derivator)

    assert derivator.derive(
        PASSWORD_BYTES, SALT, password_derivator=temporary_derivator
    ) == b"t" * 32
    assert temporary_derivator.calls == [(PASSWORD_BYTES, SALT)]
    assert configured_derivator.calls == []
    assert derivator.password_derivator is configured_derivator


@pytest.mark.parametrize("result", [b"x" * 31, b"x" * 33, bytearray(32)])
def test_invalid_password_derived_secret_is_rejected(result):
    derivator = EncryptionKeyDerivator(StubPasswordDerivator(result))

    with pytest.raises(ValidationError, match="return exactly 32 bytes"):
        derivator.derive(PASSWORD_BYTES, SALT)


@pytest.mark.parametrize("result", [b"x" * 31, b"x" * 33, bytearray(32)])
def test_invalid_final_key_is_rejected(result):
    derivator = EncryptionKeyDerivator(
        StubPasswordDerivator(), StubKeyDerivator(result)
    )
    key_file = Mock()
    key_file._get_secret.return_value = KEY_FILE_SECRET

    with pytest.raises(ValidationError, match="return exactly 32 bytes"):
        derivator.derive(PASSWORD_BYTES, SALT, key_file=key_file)


def test_closed_key_file_error_is_propagated(tmp_path):
    key_file = KeyFile.generate(tmp_path / "key.bin")
    key_file.close()
    derivator = EncryptionKeyDerivator(StubPasswordDerivator())

    with pytest.raises(KeyFileStateError, match="closed"):
        derivator.derive(PASSWORD_BYTES, SALT, key_file=key_file)
    configured_derivator = cast(
        StubPasswordDerivator, derivator.password_derivator
    )
    assert configured_derivator.calls == []


def test_invalid_key_file_interface_is_rejected_before_password_derivation():
    password_derivator = StubPasswordDerivator()
    derivator = EncryptionKeyDerivator(password_derivator)

    with pytest.raises(ValidationError, match="provide _get_secret"):
        derivator.derive(
            PASSWORD_BYTES, SALT, key_file=cast(KeyFile, object())
        )

    assert password_derivator.calls == []


def test_kdf_busy_error_is_propagated():
    busy_error = KDFBusyError("busy")
    derivator = EncryptionKeyDerivator(
        StubPasswordDerivator(error=busy_error)
    )

    with pytest.raises(KDFBusyError) as error:
        derivator.derive(PASSWORD_BYTES, SALT)

    assert error.value is busy_error


@pytest.mark.parametrize(
    "salt", [b"x" * (SALT_SIZE - 1), b"x" * (SALT_SIZE + 1)]
)
def test_salt_must_have_exact_configured_size(salt):
    derivator = EncryptionKeyDerivator(StubPasswordDerivator())

    with pytest.raises(ValidationError, match=f"exactly {SALT_SIZE} bytes"):
        derivator.derive(PASSWORD_BYTES, salt)


@pytest.mark.parametrize("password", [b"", "not prepared", bytearray(b"pw")])
def test_password_must_be_non_empty_bytes(password):
    derivator = EncryptionKeyDerivator(StubPasswordDerivator())

    expected_error = (
        "must not be empty" if password == b"" else "password must be bytes"
    )
    with pytest.raises(ValidationError, match=expected_error):
        derivator.derive(password, SALT)


def test_invalid_key_file_secret_is_rejected_before_password_derivation():
    password_derivator = StubPasswordDerivator()
    derivator = EncryptionKeyDerivator(password_derivator)
    key_file = Mock()
    key_file._get_secret.return_value = b"short"

    with pytest.raises(ValidationError, match="key file must provide"):
        derivator.derive(PASSWORD_BYTES, SALT, key_file=key_file)

    key_file._get_secret.assert_called_once_with()
    assert password_derivator.calls == []


def test_binary_password_bytes_are_passed_through_unchanged():
    password_derivator = StubPasswordDerivator()
    derivator = EncryptionKeyDerivator(password_derivator)

    assert derivator.derive(RAW_PASSWORD_BYTES, SALT) == PASSWORD_SECRET
    assert password_derivator.calls == [(RAW_PASSWORD_BYTES, SALT)]


def test_dependencies_are_read_only_and_instance_has_no_dictionary():
    derivator = EncryptionKeyDerivator(
        StubPasswordDerivator(), StubKeyDerivator()
    )

    assert not hasattr(derivator, "__dict__")
    assert set(derivator.__slots__) == {
        "_password_derivator",
        "_key_derivator",
    }
    with pytest.raises(AttributeError):
        setattr(derivator, "password_derivator", StubPasswordDerivator())
    with pytest.raises(AttributeError):
        setattr(derivator, "key_derivator", StubKeyDerivator())
