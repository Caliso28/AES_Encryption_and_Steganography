"""Atomic, collision-safe file encryption and decryption helpers."""

from pathlib import Path
import config as project_config
from config import Crypto, Files
from .exceptions import (
    CryptoFileError,
    CryptoStreamError,
    KDFBusyError,
    UnsupportedVersionError,
    ValidationError,
)
from .stream_crypto import encrypt_stream, decrypt_stream
from file_management.atomic_output import AtomicOutput
from file_management.exceptions import FileManagementError
from file_management.naming import build_output_path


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


def encrypt_file(
    src_path: str | Path,
    password: str | bytes,
    name_output: str | None = None,
    dest_path: str | Path | None = None,
    config: Crypto | None = None,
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
            assert temporary_file is not None
            with src_file.open("rb") as source_stream:
                for encrypted_chunk in encrypt_stream(
                    source_stream, password, effective_config
                ):
                    temporary_file.write(encrypted_chunk)
            return output.commit()
    except OSError as error:
        raise CryptoFileError(
            "I/O error while encrypting the file."
        ) from error


def decrypt_file(
    src_path: str | Path,
    password: str | bytes,
    name_output: str | None = None,
    dest_path: str | Path | None = None,
    config: Crypto | None = None,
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
            assert temporary_file is not None
            with src_file.open("rb") as source_stream:
                for decrypted_chunk in decrypt_stream(
                    source_stream, password, effective_config
                ):
                    temporary_file.write(decrypted_chunk)
            return output.commit()
    except OSError as error:
        raise CryptoFileError(
            "I/O error while decrypting the file."
        ) from error
