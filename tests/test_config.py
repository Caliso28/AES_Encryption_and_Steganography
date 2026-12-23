from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import cast

import pytest

from config import Crypto, KeyFileConfig
from crypto.exceptions import CryptoError, ValidationError
from shared_exceptions import (
    CryptoError as SharedCryptoError,
    ValidationError as SharedValidationError,
)


def test_base_errors_are_reexported_from_crypto_exceptions():
    assert CryptoError is SharedCryptoError
    assert ValidationError is SharedValidationError


def test_key_file_config_defaults_to_disabled_without_a_path():
    assert KeyFileConfig() == KeyFileConfig(enabled=False, path=None)


@pytest.mark.parametrize(
    ("enabled", "path"),
    [
        (False, None),
        (False, "keys/default.key"),
        (True, Path("keys/default.key")),
    ],
)
def test_key_file_config_accepts_valid_enabled_and_path_combinations(
    enabled, path
):
    config = KeyFileConfig(enabled=enabled, path=path)

    assert config.enabled is enabled
    assert config.path == (Path(path) if path is not None else None)


@pytest.mark.parametrize("enabled", [0, 1, None, "true"])
def test_key_file_config_requires_an_exact_bool(enabled):
    with pytest.raises(ValidationError, match="enabled must be a bool"):
        KeyFileConfig(enabled=enabled)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("keys/default.key", Path("keys/default.key")),
        (Path("keys/default.key"), Path("keys/default.key")),
        (None, None),
    ],
)
def test_key_file_config_accepts_supported_path_types(path, expected):
    assert KeyFileConfig(path=path).path == expected


def test_key_file_config_rejects_unsupported_path_type():
    with pytest.raises(ValidationError, match="path must be a str, Path, or None"):
        KeyFileConfig(path=cast(str | Path | None, 123))


def test_key_file_config_requires_path_when_enabled():
    with pytest.raises(ValidationError, match="path is required"):
        KeyFileConfig(enabled=True)


@pytest.mark.parametrize("path", ["", "   "])
def test_key_file_config_rejects_empty_or_whitespace_path(path):
    with pytest.raises(ValidationError, match="path must not be empty"):
        KeyFileConfig(path=path)


def test_key_file_config_preserves_path_spaces_and_accepts_unchecked_paths(
    tmp_path,
):
    spaced_path = "  key file.key  "
    missing_absolute_path = tmp_path / "does-not-exist.key"

    assert KeyFileConfig(path=spaced_path).path == Path(spaced_path)
    assert KeyFileConfig(path=Path("relative.key")).path == Path("relative.key")
    assert KeyFileConfig(path=missing_absolute_path).path == missing_absolute_path


def test_key_file_config_is_immutable():
    config = KeyFileConfig(path="key.key")

    with pytest.raises(FrozenInstanceError):
        setattr(config, "enabled", True)
    with pytest.raises(FrozenInstanceError):
        setattr(config, "path", Path("other.key"))


def test_crypto_creates_independent_default_key_file_configs():
    first = Crypto()
    second = Crypto()

    assert isinstance(first.KEY_FILE_CONFIG, KeyFileConfig)
    assert first.KEY_FILE_CONFIG == KeyFileConfig()
    assert first.KEY_FILE_CONFIG is not second.KEY_FILE_CONFIG
    with pytest.raises(FrozenInstanceError):
        setattr(first, "KEY_FILE_CONFIG", KeyFileConfig(enabled=True, path="key"))


def test_crypto_accepts_custom_key_file_config_without_changing_other_fields():
    key_file_config = KeyFileConfig(enabled=True, path="custom.key")
    config = Crypto(
        CHUNK_SIZE=1024,
        TIME_COST=2,
        KEY_FILE_CONFIG=key_file_config,
    )

    assert config.KEY_FILE_CONFIG is key_file_config
    assert config.CHUNK_SIZE == 1024
    assert config.TIME_COST == 2
    assert config.MAGIC_BYTES == b"CRP1"
