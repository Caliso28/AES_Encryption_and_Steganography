import pytest

from crypto.exceptions import ValidationError
from crypto.key_derivator import KeyDerivator

PASSWORD_SECRET = bytes(range(32))
KEY_FILE_SECRET = bytes(range(32, 64))
SALT = bytes(range(16))


class TestValidation:
    @pytest.mark.parametrize(
        ("password_secret", "key_file_secret", "salt"),
        [
            (None, KEY_FILE_SECRET, SALT),
            (PASSWORD_SECRET, None, SALT),
            (PASSWORD_SECRET, KEY_FILE_SECRET, None),
            (bytearray(PASSWORD_SECRET), KEY_FILE_SECRET, SALT),
            (PASSWORD_SECRET, bytearray(KEY_FILE_SECRET), SALT),
            (PASSWORD_SECRET, KEY_FILE_SECRET, bytearray(SALT)),
        ],
    )
    def test_non_bytes_inputs_are_rejected(
        self, password_secret, key_file_secret, salt
    ):
        with pytest.raises(ValidationError):
            KeyDerivator().derive(password_secret, key_file_secret, salt)

    @pytest.mark.parametrize(
        ("password_secret", "key_file_secret", "salt"),
        [
            (b"x" * 31, KEY_FILE_SECRET, SALT),
            (b"x" * 33, KEY_FILE_SECRET, SALT),
            (PASSWORD_SECRET, b"x" * 31, SALT),
            (PASSWORD_SECRET, b"x" * 33, SALT),
            (PASSWORD_SECRET, KEY_FILE_SECRET, b"x" * 15),
            (PASSWORD_SECRET, KEY_FILE_SECRET, b"x" * 17),
        ],
    )
    def test_invalid_input_lengths_are_rejected(
        self, password_secret, key_file_secret, salt
    ):
        with pytest.raises(ValidationError):
            KeyDerivator().derive(password_secret, key_file_secret, salt)


class TestFunctionality:
    def test_derived_key_is_32_bytes(self):
        key = KeyDerivator().derive(PASSWORD_SECRET, KEY_FILE_SECRET, SALT)

        assert isinstance(key, bytes)
        assert len(key) == 32

    def test_derivation_is_deterministic(self):
        derivator = KeyDerivator()

        assert derivator.derive(
            PASSWORD_SECRET, KEY_FILE_SECRET, SALT
        ) == derivator.derive(PASSWORD_SECRET, KEY_FILE_SECRET, SALT)

    def test_separate_instances_derive_the_same_key(self):
        first = KeyDerivator()
        second = KeyDerivator()

        assert first.derive(
            PASSWORD_SECRET, KEY_FILE_SECRET, SALT
        ) == second.derive(PASSWORD_SECRET, KEY_FILE_SECRET, SALT)

    def test_instance_does_not_store_input_secrets(self):
        derivator = KeyDerivator()

        assert not hasattr(derivator, "__dict__")

    def test_unexpected_hkdf_error_is_propagated(self, monkeypatch):
        class BrokenHKDF:
            def __init__(self, **kwargs):
                pass

            def derive(self, key_material):
                raise RuntimeError("unexpected HKDF failure")

        monkeypatch.setattr("crypto.key_derivator.HKDF", BrokenHKDF)

        with pytest.raises(RuntimeError, match="unexpected HKDF failure"):
            KeyDerivator().derive(PASSWORD_SECRET, KEY_FILE_SECRET, SALT)


class TestSensitivity:
    def test_changed_salt_changes_the_derived_key(self):
        derivator = KeyDerivator()

        assert derivator.derive(
            PASSWORD_SECRET, KEY_FILE_SECRET, SALT
        ) != derivator.derive(
            PASSWORD_SECRET, KEY_FILE_SECRET, b"x" + SALT[1:]
        )

    def test_changed_key_file_secret_changes_the_derived_key(self):
        derivator = KeyDerivator()
        changed_secret = b"x" + KEY_FILE_SECRET[1:]

        assert derivator.derive(
            PASSWORD_SECRET, KEY_FILE_SECRET, SALT
        ) != derivator.derive(PASSWORD_SECRET, changed_secret, SALT)

    def test_changed_password_secret_changes_the_derived_key(self):
        derivator = KeyDerivator()
        changed_secret = b"x" + PASSWORD_SECRET[1:]

        assert derivator.derive(
            PASSWORD_SECRET, KEY_FILE_SECRET, SALT
        ) != derivator.derive(changed_secret, KEY_FILE_SECRET, SALT)


class TestConformance:
    def test_result_matches_fixed_hkdf_sha256_reference_vector(self):
        assert (
            KeyDerivator().derive(PASSWORD_SECRET, KEY_FILE_SECRET, SALT)
            == bytes.fromhex(
                "5f11dec640ed0d73d290fc3f2650163f"
                "37e6e818d31e78f6b471223f00984daa"
            )
        )
