"""Atomic, collision-safe file encryption and decryption helpers."""

import logging
import os
from collections.abc import Generator
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import BinaryIO, overload

from authentification.key_file import KeyFile
import config as project_config
from config import Crypto, Files, KeyFileConfig
from file_management.atomic_output import AtomicOutput
from file_management.exceptions import FileManagementError
from file_management.naming import build_output_path

from .exceptions import (
    CryptoFileError,
    ValidationError,
)
from .stream_crypto import (
    _FORMAT_MAGIC,
    _HEADER_STRUCT,
    decrypt_stream,
    encrypt_stream,
)

_LOGGER = logging.getLogger(__name__)


class _KeyFileUnset:
    pass


_KEY_FILE_UNSET = _KeyFileUnset()


@contextmanager
def _managed_key_file(
    key_file: KeyFile | None | _KeyFileUnset,
    *,
    key_file_config: KeyFileConfig,
    required: bool | None = None,
) -> Generator[KeyFile | None, None, None]:
    """Resolve a key file and close it only when this function loaded it."""
    resolved_key_file: KeyFile | None
    owned_key_file = False

    if key_file is not _KEY_FILE_UNSET and key_file is not None:
        if not isinstance(key_file, KeyFile):
            raise ValidationError("key_file must be a KeyFile object.")
        if required is False:
            raise ValidationError(
                "An explicit key file is not allowed when "
                "requires_key_file is false."
            )
        resolved_key_file = key_file
    elif key_file is None:
        if required is True:
            raise ValidationError(
                "A key file is required by the encrypted data."
            )
        resolved_key_file = None
    elif required is False:
        resolved_key_file = None
    else:
        if not isinstance(key_file_config, KeyFileConfig):
            raise ValidationError("The key-file configuration is invalid.")
        if type(key_file_config.enabled) is not bool:
            raise ValidationError("The key-file configuration is invalid.")
        if not key_file_config.enabled:
            if required is True:
                raise ValidationError(
                    "A key file is required by the encrypted data."
                )
            resolved_key_file = None
        else:
            if not isinstance(key_file_config.path, (str, os.PathLike)):
                raise ValidationError(
                    "The enabled key-file configuration must provide a path."
                )
            resolved_key_file = KeyFile.load(key_file_config.path)
            owned_key_file = True

    try:
        yield resolved_key_file
    except BaseException:
        if owned_key_file and resolved_key_file is not None:
            try:
                resolved_key_file.close()
            except BaseException:
                _LOGGER.exception(
                    "Could not close a loaded key file while preserving "
                    "an earlier exception."
                )
        raise
    else:
        if owned_key_file and resolved_key_file is not None:
            resolved_key_file.close()


def _header_requires_key_file(source_stream: BinaryIO) -> bool | None:
    """Read only the CRP1 key-file flag, leaving full validation to the stream."""
    header_prefix = source_stream.read(_HEADER_STRUCT.size)
    source_stream.seek(0)
    if (
        len(header_prefix) == _HEADER_STRUCT.size
        and header_prefix[: len(_FORMAT_MAGIC)] == _FORMAT_MAGIC
        and header_prefix[len(_FORMAT_MAGIC)] in (0, 1)
    ):
        return bool(header_prefix[len(_FORMAT_MAGIC)])
    return None


def _output_path(src_path: Path, dest_dir: Path, index: int) -> Path:
    """Build the next non-overwriting encrypted filename candidate."""
    return build_output_path(
        dest_dir,
        f"{src_path.stem}_encrypted{src_path.suffix}",
        index,
    )


def _decrypted_output_path(src_path: Path, dest_dir: Path, index: int) -> Path:
    """Build the next non-overwriting decrypted filename candidate."""
    encrypted_stem = src_path.stem
    marker = ""
    marker_position = encrypted_stem.rfind("_encrypted(")
    if marker_position >= 0 and encrypted_stem.endswith(")"):
        marker_number = encrypted_stem[
            marker_position + len("_encrypted(") : -1
        ]
        if marker_number.isdigit():
            encrypted_stem = encrypted_stem[:marker_position]
            marker = f"({marker_number})"
    elif encrypted_stem.endswith("_encrypted"):
        encrypted_stem = encrypted_stem[: -len("_encrypted")]
    elif encrypted_stem.endswith("_aes"):
        encrypted_stem = encrypted_stem[: -len("_aes")]
    decrypted_stem = f"{encrypted_stem}_decrypted{marker}"
    return build_output_path(
        dest_dir,
        f"{decrypted_stem}{src_path.suffix}",
        index,
    )


def _selected_output_name(
    name_output: str | None,
    global_files: Files,
) -> str | None:
    selected_name = (
        name_output if name_output is not None else global_files.output_name
    )
    if selected_name is None:
        return None
    if not isinstance(selected_name, str):
        raise ValidationError("Invalid output name.")
    if not selected_name or selected_name in {".", ".."}:
        raise ValidationError("Invalid output name.")
    if "/" in selected_name or "\\" in selected_name:
        raise ValidationError("Invalid output name.")
    if Path(selected_name).suffix:
        raise ValidationError("The output name must not include an extension.")
    return selected_name


@overload
def encrypt_file(
    src_path: str | Path,
    password: str | bytes,
    name_output: str | None = None,
    dest_path: str | Path | None = None,
    config: Crypto | None = None,
) -> Path: ...


@overload
def encrypt_file(
    src_path: str | Path,
    password: str | bytes,
    name_output: str | None = None,
    dest_path: str | Path | None = None,
    config: Crypto | None = None,
    key_file: KeyFile | None = ...,
) -> Path: ...


def encrypt_file(
    src_path: str | Path,
    password: str | bytes,
    name_output: str | None = None,
    dest_path: str | Path | None = None,
    config: Crypto | None = None,
    key_file: KeyFile | None | _KeyFileUnset = _KEY_FILE_UNSET,
) -> Path:
    """Encrypt a file as a versioned authenticated stream.

    Output is written to a temporary file in the destination directory and
    atomically published without replacement after encryption succeeds.
    Existing outputs are preserved; numbered names are selected when needed,
    using parentheses before the extension (for example,
    ``document_encrypted(1).pdf``).

    Args:
        src_path: Existing source file.
        password: Password as UTF-8 text or raw bytes.
        name_output: Output filename stem, without an extension. Overrides
            ``files.output_name`` from the project configuration.
        dest_path: Existing destination directory; overrides
            ``files.dest_path`` from the project configuration. Despite its
            name, this argument is a directory.
        config: Stream format and KDF configuration, or ``None`` for defaults.
        key_file: Open key-file object to use, or ``None`` to explicitly
            disable the configured key file. If omitted, the configured key
            file is loaded when enabled.

    Returns:
        The path of the newly created encrypted file.

    Raises:
        ValidationError: If a path, password, or configuration has an invalid
            type or value.
        CryptoFileError: If a path is missing or file I/O fails.
        FileManagementError: If temporary output creation or publication fails.
        KDFBusyError: If the process-wide key-derivation semaphore times out.
        UnsupportedVersionError: If the effective stream format identifier
            differs from the package format.
    """
    if not isinstance(src_path, (str, Path)):
        raise ValidationError("Invalid source file path.")
    src_file = Path(src_path)

    if not src_file.exists():
        raise CryptoFileError("Path does not exist on this volume.")
    if not src_file.is_file():
        raise ValidationError("The source path must identify a file.")

    if config is not None and not isinstance(config, Crypto):
        raise ValidationError("Invalid configuration object.")
    effective_config = config if config is not None else Crypto()
    global_files = project_config.files
    if not isinstance(global_files, Files):
        raise ValidationError("Invalid files configuration object.")
    selected_output_name = _selected_output_name(name_output, global_files)

    selected_dest_path = (
        dest_path if dest_path is not None else global_files.dest_path
    )
    if selected_dest_path is not None and not isinstance(
        selected_dest_path, (str, Path)
    ):
        raise ValidationError("Invalid destination path.")
    dest_dir = (
        src_file.parent
        if selected_dest_path is None
        else Path(selected_dest_path)
    )
    if not dest_dir.exists():
        raise CryptoFileError("Destination directory does not exist.")
    if not dest_dir.is_dir():
        raise ValidationError("Destination path must be a directory.")

    if not isinstance(password, (str, bytes)):
        raise ValidationError("Invalid password.")
    if selected_output_name is None:
        target_name = _output_path(src_file, dest_dir, 1).name
    else:
        target_name = f"{selected_output_name}{src_file.suffix}"
    try:
        with AtomicOutput(
            dest_dir,
            target_name,
        ) as output:
            temporary_file = output.stream
            if temporary_file is None:
                raise FileManagementError(
                    "Atomic output stream is not available."
                )
            with _managed_key_file(
                key_file,
                key_file_config=effective_config.KEY_FILE_CONFIG,
            ) as resolved_key_file:
                with src_file.open("rb") as source_stream:
                    for encrypted_chunk in encrypt_stream(
                        source_stream,
                        password,
                        effective_config,
                        key_file=resolved_key_file,
                    ):
                        temporary_file.write(encrypted_chunk)
            return output.commit()
    except OSError as error:
        raise CryptoFileError(
            "I/O error while encrypting the file."
        ) from error


@overload
def decrypt_file(
    src_path: str | Path,
    password: str | bytes,
    name_output: str | None = None,
    dest_path: str | Path | None = None,
    config: Crypto | None = None,
) -> Path: ...


@overload
def decrypt_file(
    src_path: str | Path,
    password: str | bytes,
    name_output: str | None = None,
    dest_path: str | Path | None = None,
    config: Crypto | None = None,
    key_file: KeyFile | None = ...,
) -> Path: ...


def decrypt_file(
    src_path: str | Path,
    password: str | bytes,
    name_output: str | None = None,
    dest_path: str | Path | None = None,
    config: Crypto | None = None,
    key_file: KeyFile | None | _KeyFileUnset = _KEY_FILE_UNSET,
) -> Path:
    """Authenticate and decrypt a versioned encrypted file.

    Output is staged in a temporary file and published only after the complete
    stream has been authenticated. Existing outputs are preserved; numbered
    names are selected when necessary, using parentheses before the extension
    (for example, ``document_decrypted(1).pdf``).

    Args:
        src_path: Existing encrypted source file.
        password: Password as UTF-8 text or raw bytes.
        name_output: Output filename stem, without an extension. Overrides
            ``files.output_name`` from the project configuration.
        dest_path: Existing destination directory; overrides
            ``files.dest_path`` from the project configuration. Despite its
            name, this argument is a directory.
        config: Stream format and resource-limit configuration, or ``None``
            for defaults.
        key_file: Open key-file object to use, or ``None`` to explicitly
            disable the configured key file. If omitted, the configured key
            file is loaded only when required by the stream header.

    Returns:
        The path of the newly created plaintext file.

    Raises:
        ValidationError: If a path, password, or configuration has an invalid
            type or value.
        CryptoFileError: If a path is missing or file I/O fails.
        FileManagementError: If temporary output creation or publication fails.
        KDFBusyError: If the process-wide key-derivation semaphore times out.
        CryptoStreamError: If the stream header is invalid, unsupported,
            truncated, or fails authentication.
    """
    if not isinstance(src_path, (str, Path)):
        raise ValidationError("Invalid source file path.")
    src_file = Path(src_path)

    if not src_file.exists():
        raise CryptoFileError("Path does not exist on this volume.")
    if not src_file.is_file():
        raise ValidationError("The source path must identify a file.")
    if config is not None and not isinstance(config, Crypto):
        raise ValidationError("Invalid configuration object.")
    effective_config = config if config is not None else Crypto()
    global_files = project_config.files
    if not isinstance(global_files, Files):
        raise ValidationError("Invalid files configuration object.")
    selected_output_name = _selected_output_name(name_output, global_files)

    selected_dest_path = (
        dest_path if dest_path is not None else global_files.dest_path
    )
    if selected_dest_path is not None and not isinstance(
        selected_dest_path, (str, Path)
    ):
        raise ValidationError("Invalid destination path.")
    dest_dir = (
        src_file.parent
        if selected_dest_path is None
        else Path(selected_dest_path)
    )
    if not dest_dir.exists():
        raise CryptoFileError("Destination directory does not exist.")
    if not dest_dir.is_dir():
        raise ValidationError("Destination path must be a directory.")

    if not isinstance(password, (str, bytes)):
        raise ValidationError("Invalid password.")
    if selected_output_name is None:
        target_name = _decrypted_output_path(src_file, dest_dir, 1).name
    else:
        target_name = f"{selected_output_name}{src_file.suffix}"
    try:
        with AtomicOutput(
            dest_dir,
            target_name,
        ) as output:
            temporary_file = output.stream
            if temporary_file is None:
                raise FileManagementError(
                    "Atomic output stream is not available."
                )
            with src_file.open("rb") as source_stream:
                key_file_required = _header_requires_key_file(source_stream)
                key_file_context = (
                    nullcontext(None)
                    if key_file_required is None
                    else _managed_key_file(
                        key_file,
                        key_file_config=effective_config.KEY_FILE_CONFIG,
                        required=key_file_required,
                    )
                )
                with key_file_context as resolved_key_file:
                    for decrypted_chunk in decrypt_stream(
                        source_stream,
                        password,
                        effective_config,
                        key_file=resolved_key_file,
                    ):
                        temporary_file.write(decrypted_chunk)
            return output.commit()
    except OSError as error:
        raise CryptoFileError(
            "I/O error while decrypting the file."
        ) from error
