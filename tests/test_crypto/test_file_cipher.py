import multiprocessing
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from typing import cast

import pytest

from authentification.exceptions import KeyFileStateError
from authentification.key_file import KeyFile
from config import Crypto, KeyFileConfig, KDFProfile
from crypto import file_cipher
from crypto.encryption_key_derivator import EncryptionKeyDerivator
from crypto.exceptions import (
    CryptoFileError,
    HeaderError,
    IntegrityError,
    ValidationError,
)
from crypto.file_cipher import decrypt_file as decrypt_file_to_path
from crypto.file_cipher import encrypt_file
from crypto.stream_crypto import decrypt_stream, encrypt_stream
from file_management import atomic_output
from file_management.atomic_output import AtomicOutput
from file_management.exceptions import (
    OutputCreationError,
    OutputPublicationError,
)

PASSWORD = "test passphrase"
CONFIG = Crypto(
    CHUNK_SIZE=32,
    MEMORY_COST=8 * 1024,
    TIME_COST=1,
    PARALLELISM=1,
    KDF_PROFILE=KDFProfile.TEST,
)


def _config_with_key_file(path: str | Path | None) -> Crypto:
    return replace(
        CONFIG,
        KEY_FILE_CONFIG=KeyFileConfig(
            enabled=path is not None,
            path=path,
        ),
    )


def _encrypt_file_with_barrier(source_path, destination, barrier, results):
    original_encrypt_stream = file_cipher.encrypt_stream
    synchronized = False

    def synchronized_encrypt_stream(*args, **kwargs):
        nonlocal synchronized
        yield from original_encrypt_stream(*args, **kwargs)
        if not synchronized:
            synchronized = True
            barrier.wait(timeout=20)

    file_cipher.encrypt_stream = synchronized_encrypt_stream
    results.put(
        str(
            file_cipher.encrypt_file(
                source_path, PASSWORD, None, destination, CONFIG
            )
        )
    )


def decrypt_file(path, password=PASSWORD, config=CONFIG):
    with path.open("rb") as encrypted_file:
        return b"".join(decrypt_stream(encrypted_file, password, config))


def test_encrypt_file_uses_encrypted_suffix_and_round_trips(tmp_path):
    source = tmp_path / "document.txt"
    source.write_bytes(b"content to encrypt")

    result = encrypt_file(source, PASSWORD, None, None, CONFIG)

    assert result == tmp_path / "document_encrypted.txt"
    assert decrypt_file(result) == b"content to encrypt"
    decrypted_path = decrypt_file_to_path(result, PASSWORD, config=CONFIG)
    assert decrypted_path == tmp_path / "document_decrypted.txt"
    assert decrypted_path.read_bytes() == b"content to encrypt"


def test_decrypt_file_matches_numbered_encrypted_name(tmp_path):
    source = tmp_path / "document.txt"
    source.write_bytes(b"numbered content")
    encrypted_path = tmp_path / "document_encrypted(1).txt"
    encrypted_path.write_bytes(
        b"".join(
            encrypt_stream(BytesIO(source.read_bytes()), PASSWORD, CONFIG)
        )
    )

    result = decrypt_file_to_path(encrypted_path, PASSWORD, config=CONFIG)

    assert result == tmp_path / "document_decrypted(1).txt"
    assert result.read_bytes() == b"numbered content"


def test_decrypt_file_preserves_encryption_number_for_repeated_decryptions(
    tmp_path,
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"content")
    encrypted_path = tmp_path / "document_encrypted(1).txt"
    encrypted_path.write_bytes(
        b"".join(
            encrypt_stream(BytesIO(source.read_bytes()), PASSWORD, CONFIG)
        )
    )

    first = decrypt_file_to_path(encrypted_path, PASSWORD, config=CONFIG)
    second = decrypt_file_to_path(encrypted_path, PASSWORD, config=CONFIG)

    assert first == tmp_path / "document_decrypted(1).txt"
    assert second == tmp_path / "document_decrypted(2).txt"
    assert first.read_bytes() == second.read_bytes() == b"content"


@pytest.mark.parametrize(
    ("builder", "source_name", "index", "expected_name"),
    [
        (
            file_cipher._output_path,
            "document.txt",
            2,
            "document_encrypted(1).txt",
        ),
        (
            file_cipher._decrypted_output_path,
            "document_encrypted(3).txt",
            2,
            "document_decrypted(4).txt",
        ),
    ],
)
def test_file_name_builders_share_parenthesized_numbering(
    tmp_path, builder, source_name, index, expected_name
):
    assert (
        builder(Path(source_name), tmp_path, index)
        == tmp_path / expected_name
    )


def test_decrypt_file_writes_to_explicit_destination(tmp_path):
    source = tmp_path / "source.txt"
    source.write_bytes(b"contenu")
    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)
    destination = tmp_path / "output"
    destination.mkdir()

    result = decrypt_file_to_path(
        encrypted_path, PASSWORD, None, destination, CONFIG
    )

    assert result == destination / "source_decrypted.txt"
    assert result.read_bytes() == b"contenu"


def test_decrypt_file_commits_after_authenticated_stream_is_exhausted(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"contenu authentifie")
    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)
    original_decrypt_stream = file_cipher.decrypt_stream
    original_commit = AtomicOutput.commit
    stream_exhausted = False

    def track_stream_exhaustion(*args, **kwargs):
        nonlocal stream_exhausted
        yield from original_decrypt_stream(*args, **kwargs)
        stream_exhausted = True

    def require_exhausted_stream(output):
        assert stream_exhausted
        return original_commit(output)

    monkeypatch.setattr(file_cipher, "decrypt_stream", track_stream_exhaustion)
    monkeypatch.setattr(AtomicOutput, "commit", require_exhausted_stream)

    result = decrypt_file_to_path(encrypted_path, PASSWORD, config=CONFIG)

    assert stream_exhausted
    assert result.read_bytes() == b"contenu authentifie"


def test_decrypt_file_handles_empty_file(tmp_path):
    source = tmp_path / "empty.txt"
    source.write_bytes(b"")
    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)

    result = decrypt_file_to_path(encrypted_path, PASSWORD, config=CONFIG)

    assert result == tmp_path / "empty_decrypted.txt"
    assert result.read_bytes() == b""


def test_decrypt_file_supports_source_without_extension(tmp_path):
    source = tmp_path / "document"
    source.write_bytes(b"contenu sans extension")
    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)

    result = decrypt_file_to_path(encrypted_path, PASSWORD, config=CONFIG)

    assert result == tmp_path / "document_decrypted"
    assert result.read_bytes() == b"contenu sans extension"


@pytest.mark.parametrize(
    ("filename", "expected_name"),
    [
        ("renamed.bin", "renamed_decrypted.bin"),
        ("renamed_aes.bin", "renamed_decrypted.bin"),
    ],
)
def test_decrypt_file_accepts_renamed_encrypted_files(
    tmp_path, filename, expected_name
):
    encrypted_path = tmp_path / filename
    encrypted_path.write_bytes(
        b"".join(encrypt_stream(BytesIO(b"contenu"), PASSWORD, CONFIG))
    )

    result = decrypt_file_to_path(encrypted_path, PASSWORD, config=CONFIG)

    assert result == tmp_path / expected_name
    assert result.read_bytes() == b"contenu"


def test_encrypt_file_handles_empty_file(tmp_path):
    source = tmp_path / "empty.txt"
    source.write_bytes(b"")

    result = encrypt_file(source, PASSWORD, None, tmp_path, CONFIG)

    assert result == tmp_path / "empty_encrypted.txt"
    assert decrypt_file(result) == b""


def test_encrypt_file_writes_to_explicit_destination(tmp_path):
    source = tmp_path / "source.txt"
    destination = tmp_path / "output"
    source.write_bytes(b"contenu")
    destination.mkdir()

    result = encrypt_file(source, PASSWORD, None, destination, CONFIG)

    assert result.parent == destination
    assert decrypt_file(result) == b"contenu"


def test_encrypt_and_decrypt_file_use_explicit_output_name(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"contenu")
    monkeypatch.setattr("config.files.output_name", "configured")

    encrypted = encrypt_file(
        source, PASSWORD, "encrypted-custom", tmp_path, CONFIG
    )
    decrypted = decrypt_file_to_path(
        encrypted, PASSWORD, "decrypted-custom", tmp_path, CONFIG
    )

    assert encrypted == tmp_path / "encrypted-custom.txt"
    assert decrypted == tmp_path / "decrypted-custom.txt"
    assert decrypted.read_bytes() == b"contenu"


def test_encrypt_and_decrypt_file_use_configured_output_name(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"contenu configure")
    monkeypatch.setattr("config.files.output_name", "configured")

    encrypted = encrypt_file(source, PASSWORD, config=CONFIG)
    destination = tmp_path / "decrypted"
    destination.mkdir()
    decrypted = decrypt_file_to_path(
        encrypted, PASSWORD, None, destination, CONFIG
    )

    assert encrypted == tmp_path / "configured.txt"
    assert decrypted == destination / "configured.txt"
    assert decrypted.read_bytes() == b"contenu configure"


@pytest.mark.parametrize(
    "name_output",
    ["", ".", "..", "folder/name", "folder\\name", "name.txt", 123],
)
def test_encrypt_file_rejects_invalid_output_name(tmp_path, name_output):
    source = tmp_path / "source.txt"
    source.write_bytes(b"source")

    with pytest.raises(ValidationError, match="output name"):
        encrypt_file(source, PASSWORD, name_output, tmp_path, CONFIG)


def test_file_cipher_uses_global_destination_by_default(tmp_path, monkeypatch):
    source = tmp_path / "source.txt"
    destination = tmp_path / "output"
    source.write_bytes(b"contenu")
    destination.mkdir()
    monkeypatch.setattr("config.files.dest_path", destination)

    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)
    decrypted_path = decrypt_file_to_path(
        encrypted_path, PASSWORD, config=CONFIG
    )

    assert encrypted_path == destination / "source_encrypted.txt"
    assert decrypted_path == destination / "source_decrypted.txt"
    assert decrypted_path.read_bytes() == b"contenu"


def test_explicit_destination_overrides_global_destination(
    tmp_path, monkeypatch
):
    source = tmp_path / "source.txt"
    configured_destination = tmp_path / "configured"
    explicit_destination = tmp_path / "explicit"
    decrypted_destination = tmp_path / "decrypted"
    source.write_bytes(b"contenu")
    configured_destination.mkdir()
    explicit_destination.mkdir()
    decrypted_destination.mkdir()
    monkeypatch.setattr("config.files.dest_path", configured_destination)

    encrypted_path = encrypt_file(
        source, PASSWORD, None, explicit_destination, CONFIG
    )
    decrypted_path = decrypt_file_to_path(
        encrypted_path, PASSWORD, None, decrypted_destination, CONFIG
    )

    assert encrypted_path.parent == explicit_destination
    assert decrypted_path.parent == decrypted_destination
    assert decrypted_path.read_bytes() == b"contenu"


@pytest.mark.parametrize(
    ("destination", "error", "message"),
    [
        (123, ValidationError, "Invalid destination path."),
        ("missing", CryptoFileError, "Destination directory does not exist."),
        ("file", ValidationError, "Destination path must be a directory."),
    ],
)
def test_encrypt_file_validates_configured_destination(
    tmp_path, destination, error, message, monkeypatch
):
    source = tmp_path / "source.txt"
    source.write_bytes(b"source")
    if destination == "missing":
        destination = tmp_path / destination
    elif destination == "file":
        destination = tmp_path / destination
        destination.write_text("not a directory")
    monkeypatch.setattr("config.files.dest_path", destination)

    with pytest.raises(error, match=message):
        encrypt_file(source, PASSWORD, config=CONFIG)


def test_encrypt_file_defaults_to_source_directory_and_default_config(
    tmp_path,
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"contenu avec la configuration par defaut")

    result = encrypt_file(str(source), PASSWORD)

    assert result == tmp_path / "document_encrypted.txt"
    assert (
        decrypt_file(result, config=Crypto())
        == b"contenu avec la configuration par defaut"
    )


def test_encrypt_file_numbers_existing_results(tmp_path):
    source = tmp_path / "document.txt"
    source.write_bytes(b"second contenu")
    (tmp_path / "document_encrypted.txt").write_bytes(b"premier resultat")

    result = encrypt_file(source, PASSWORD, None, tmp_path, CONFIG)

    assert result == tmp_path / "document_encrypted(1).txt"
    assert decrypt_file(result) == b"second contenu"
    assert (
        tmp_path / "document_encrypted.txt"
    ).read_bytes() == b"premier resultat"


def test_encrypt_file_skips_all_existing_numbered_results(tmp_path):
    source = tmp_path / "document.txt"
    source.write_bytes(b"nouveau contenu")
    (tmp_path / "document_encrypted.txt").write_bytes(b"premier resultat")
    (tmp_path / "document_encrypted(1).txt").write_bytes(b"deuxieme resultat")

    result = encrypt_file(source, PASSWORD, None, tmp_path, CONFIG)

    assert result == tmp_path / "document_encrypted(2).txt"
    assert decrypt_file(result) == b"nouveau contenu"


def test_encrypt_file_supports_source_without_extension(tmp_path):
    source = tmp_path / "document"
    source.write_bytes(b"contenu sans extension")

    result = encrypt_file(source, PASSWORD, None, tmp_path, CONFIG)

    assert result == tmp_path / "document_encrypted"
    assert decrypt_file(result) == b"contenu sans extension"


def test_encrypt_file_accepts_password_as_bytes(tmp_path):
    source = tmp_path / "document.txt"
    source.write_bytes(b"contenu")

    result = encrypt_file(
        source, PASSWORD.encode("utf-8"), None, tmp_path, CONFIG
    )

    assert decrypt_file(result) == b"contenu"


def test_file_cipher_wraps_source_open_errors(tmp_path, monkeypatch):
    source = tmp_path / "source.txt"
    source.write_bytes(b"contenu")
    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)
    original_open = Path.open

    def fail_source_open(path, *args, **kwargs):
        if path in (source, encrypted_path):
            raise PermissionError("source is locked")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_source_open)

    for operation, path in (
        (encrypt_file, source),
        (decrypt_file_to_path, encrypted_path),
    ):
        with pytest.raises(CryptoFileError, match="I/O error") as error:
            operation(path, PASSWORD, config=CONFIG)
        assert isinstance(error.value.__cause__, PermissionError)


def test_encrypt_file_preserves_file_created_while_output_is_being_written(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"source content")
    first_candidate = tmp_path / "document_encrypted.txt"
    publish_operation = (
        "rename" if atomic_output.platform.system() == "Windows" else "link"
    )
    original_publish = getattr(atomic_output.os, publish_operation)
    created_during_publish = False

    def create_collision_then_publish(temporary_path, final_path):
        nonlocal created_during_publish
        if final_path == first_candidate and not created_during_publish:
            created_during_publish = True
            first_candidate.write_bytes(b"created concurrently")
        return original_publish(temporary_path, final_path)

    monkeypatch.setattr(
        atomic_output.os, publish_operation, create_collision_then_publish
    )

    result = encrypt_file(source, PASSWORD, None, tmp_path, CONFIG)

    assert result == tmp_path / "document_encrypted(1).txt"
    assert first_candidate.read_bytes() == b"created concurrently"
    assert decrypt_file(result) == b"source content"


def test_encrypt_file_serializes_same_output_name_concurrently(tmp_path):
    source_dirs = [tmp_path / "first", tmp_path / "second"]
    source_data = [b"first source", b"second source"]
    for source_dir, data in zip(source_dirs, source_data):
        source_dir.mkdir()
        (source_dir / "shared.txt").write_bytes(data)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(
                lambda source: encrypt_file(
                    source, PASSWORD, None, tmp_path, CONFIG
                ),
                [source_dir / "shared.txt" for source_dir in source_dirs],
            )
        )

    assert {result.name for result in results} == {
        "shared_encrypted.txt",
        "shared_encrypted(1).txt",
    }
    assert {decrypt_file(result) for result in results} == set(source_data)


def test_encrypt_file_does_not_overwrite_between_processes(tmp_path):
    context = multiprocessing.get_context("spawn")
    source_dirs = [tmp_path / "first", tmp_path / "second"]
    source_data = [b"first process", b"second process"]
    for source_dir, data in zip(source_dirs, source_data):
        source_dir.mkdir()
        (source_dir / "shared.txt").write_bytes(data)

    barrier = context.Barrier(2)
    results = context.Queue()
    processes = [
        context.Process(
            target=_encrypt_file_with_barrier,
            args=(source_dir / "shared.txt", tmp_path, barrier, results),
        )
        for source_dir in source_dirs
    ]

    try:
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=30)

        assert all(not process.is_alive() for process in processes)
        assert [process.exitcode for process in processes] == [0, 0]
        result_paths = {Path(results.get(timeout=1)) for _ in processes}
        assert {path.name for path in result_paths} == {
            "shared_encrypted.txt",
            "shared_encrypted(1).txt",
        }
        assert {decrypt_file(path) for path in result_paths} == set(
            source_data
        )
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join()
        results.close()


def test_encrypt_file_removes_temporary_file_on_encryption_error(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"source")
    existing_result = tmp_path / "document_encrypted.txt"
    existing_result.write_bytes(b"do not replace")

    def failing_encrypt_stream(*args, **kwargs):
        yield b"partial encrypted data"
        raise IntegrityError("encryption failed")

    monkeypatch.setattr(
        "crypto.file_cipher.encrypt_stream", failing_encrypt_stream
    )

    with pytest.raises(IntegrityError, match="encryption failed"):
        encrypt_file(source, PASSWORD, None, tmp_path, CONFIG)

    assert existing_result.read_bytes() == b"do not replace"
    assert not (tmp_path / "document_encrypted(1).txt").exists()
    assert list(tmp_path.glob("*.tmp")) == []
    assert list(tmp_path.glob(".*.tmp")) == []


def test_decrypt_file_removes_temporary_file_on_decryption_error(
    tmp_path, monkeypatch
):
    encrypted_path = tmp_path / "document_encrypted.txt"
    encrypted_path.write_bytes(b"encrypted data")

    def failing_decrypt_stream(*args, **kwargs):
        yield b"partial decrypted data"
        raise IntegrityError("decryption failed")

    monkeypatch.setattr(
        "crypto.file_cipher.decrypt_stream", failing_decrypt_stream
    )

    with pytest.raises(IntegrityError, match="decryption failed"):
        decrypt_file_to_path(encrypted_path, PASSWORD, config=CONFIG)

    assert not (tmp_path / "document_decrypted.txt").exists()
    assert list(tmp_path.glob("*.tmp")) == []
    assert list(tmp_path.glob(".*.tmp")) == []


@pytest.mark.parametrize(
    "wrong_password", [True, False], ids=["wrong-password", "tampered-data"]
)
def test_decrypt_file_rejects_invalid_ciphertext_without_leaving_output(
    tmp_path, wrong_password, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"contenu suffisamment long pour plusieurs blocs")
    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)

    if not wrong_password:
        encrypted_data = bytearray(encrypted_path.read_bytes())
        encrypted_data[-1] ^= 1
        encrypted_path.write_bytes(encrypted_data)

    password = "incorrect" if wrong_password else PASSWORD
    commit_calls = []
    original_commit = AtomicOutput.commit

    def track_commit(output):
        commit_calls.append(output)
        return original_commit(output)

    monkeypatch.setattr(AtomicOutput, "commit", track_commit)

    with pytest.raises(IntegrityError):
        decrypt_file_to_path(encrypted_path, password, config=CONFIG)

    assert commit_calls == []
    assert not (tmp_path / "document_decrypted.txt").exists()
    assert list(tmp_path.glob("*.tmp")) == []
    assert list(tmp_path.glob(".*.tmp")) == []


def test_encrypt_file_rejects_non_directory_destination(tmp_path):
    source = tmp_path / "source.txt"
    source.write_bytes(b"source")
    destination = tmp_path / "not-a-directory"
    destination.write_text("file")

    with pytest.raises(
        ValidationError, match="Destination path must be a directory."
    ):
        encrypt_file(source, PASSWORD, None, destination, CONFIG)


def test_encrypt_file_rejects_missing_source(tmp_path):
    with pytest.raises(
        CryptoFileError, match="Path does not exist on this volume."
    ):
        encrypt_file(
            tmp_path / "missing.txt", PASSWORD, None, tmp_path, CONFIG
        )


def test_encrypt_file_rejects_directory_as_source(tmp_path):
    with pytest.raises(
        ValidationError, match="The source path must identify a file"
    ):
        encrypt_file(tmp_path, PASSWORD, None, tmp_path, CONFIG)


def test_encrypt_file_rejects_missing_destination_directory(tmp_path):
    source = tmp_path / "source.txt"
    source.write_bytes(b"source")

    with pytest.raises(
        CryptoFileError, match="Destination directory does not exist."
    ):
        encrypt_file(source, PASSWORD, None, tmp_path / "missing", CONFIG)


def test_decrypt_file_rejects_missing_destination_directory(tmp_path):
    source = tmp_path / "document.txt"
    source.write_bytes(b"source")
    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)

    with pytest.raises(
        CryptoFileError, match="Destination directory does not exist."
    ):
        decrypt_file_to_path(
            encrypted_path, PASSWORD, None, tmp_path / "missing", CONFIG
        )


def test_decrypt_file_rejects_non_directory_destination(tmp_path):
    source = tmp_path / "document.txt"
    source.write_bytes(b"source")
    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)
    destination = tmp_path / "not-a-directory"
    destination.write_text("file")

    with pytest.raises(
        ValidationError, match="Destination path must be a directory."
    ):
        decrypt_file_to_path(
            encrypted_path, PASSWORD, None, destination, CONFIG
        )


@pytest.mark.parametrize(
    ("source_path", "destination", "password", "config", "message"),
    [
        (123, None, PASSWORD, CONFIG, "Invalid source file path."),
        ("{source}", 123, PASSWORD, CONFIG, "Invalid destination path."),
        ("{source}", None, 123, CONFIG, "Invalid password."),
        (
            "{source}",
            None,
            PASSWORD,
            object(),
            "Invalid configuration object.",
        ),
    ],
)
def test_encrypt_file_rejects_invalid_argument_types(
    tmp_path, source_path, destination, password, config, message
):
    source = tmp_path / "source.txt"
    source.write_bytes(b"source")
    if source_path == "{source}":
        source_path = source

    with pytest.raises(ValidationError, match=message):
        encrypt_file(source_path, password, None, destination, config)


@pytest.mark.parametrize(
    ("stage", "exception"),
    [
        ("source-open", PermissionError("source unavailable")),
        ("temporary-create", OutputCreationError("temporary unavailable")),
        ("stream-write", OSError("disk full")),
        ("flush", OSError("flush failed")),
        ("sync", OSError("sync failed")),
        ("publish", OSError("hard link failed")),
    ],
)
def test_encrypt_file_failure_at_each_publication_stage_is_atomic(
    tmp_path, monkeypatch, stage, exception
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"source content")

    if stage == "source-open":
        original_open = Path.open

        def fail_open(path, *args, **kwargs):
            if path == source:
                raise exception
            return original_open(path, *args, **kwargs)

        monkeypatch.setattr(Path, "open", fail_open)
        expected = CryptoFileError
    elif stage == "temporary-create":
        monkeypatch.setattr(
            atomic_output,
            "NamedTemporaryFile",
            lambda **_kwargs: (_ for _ in ()).throw(exception),
        )
        expected = OutputCreationError
    elif stage == "stream-write":

        class FailingWriteStream:
            name = str(tmp_path / ".document.txt.write.tmp")

            def write(self, _data):
                raise exception

            def flush(self):
                pass

            def fileno(self):
                return 1

            def close(self):
                pass

        monkeypatch.setattr(
            atomic_output,
            "NamedTemporaryFile",
            lambda **_kwargs: FailingWriteStream(),
        )
        expected = CryptoFileError
    elif stage == "flush":

        class FailingFlushStream:
            name = str(tmp_path / ".document.txt.flush.tmp")

            def write(self, data):
                del data

            def flush(self):
                raise exception

            def fileno(self):
                return 1

            def close(self):
                pass

        monkeypatch.setattr(
            atomic_output,
            "NamedTemporaryFile",
            lambda **_kwargs: FailingFlushStream(),
        )
        expected = OutputPublicationError
    elif stage == "sync":
        monkeypatch.setattr(
            atomic_output.os,
            "fsync",
            lambda _fd: (_ for _ in ()).throw(exception),
        )
        expected = OutputPublicationError
    else:
        monkeypatch.setattr(
            atomic_output.os,
            (
                "rename"
                if atomic_output.platform.system() == "Windows"
                else "link"
            ),
            lambda _source, _destination: (_ for _ in ()).throw(exception),
        )
        expected = OutputPublicationError

    with pytest.raises(expected):
        encrypt_file(source, PASSWORD, None, tmp_path, CONFIG)

    assert not (tmp_path / "document_encrypted.txt").exists()
    assert not (tmp_path / "document_encrypted(1).txt").exists()


def test_file_cipher_uses_configured_key_file_for_round_trip(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"configured key-file content")
    key_path = tmp_path / "configured.key"
    KeyFile.generate(key_path).close()
    config = _config_with_key_file(key_path)
    loaded = []
    original_load = KeyFile.load

    def track_load(path):
        key_file = original_load(path)
        loaded.append(key_file)
        return key_file

    monkeypatch.setattr(KeyFile, "load", track_load)

    encrypted_path = encrypt_file(source, PASSWORD, config=config)
    assert encrypted_path.read_bytes()[4] == 1
    assert loaded[0].is_closed
    decrypted_path = decrypt_file_to_path(
        encrypted_path, PASSWORD, config=config
    )

    assert len(loaded) == 2
    assert all(key_file.is_closed for key_file in loaded)
    assert decrypted_path.read_bytes() == source.read_bytes()


def test_explicit_none_disables_configured_key_file_for_both_operations(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"no configured key")
    config = _config_with_key_file(tmp_path / "missing.key")

    def unexpected_load(_path):
        raise AssertionError("explicit None must disable configured loading")

    monkeypatch.setattr(KeyFile, "load", unexpected_load)
    encrypted_path = encrypt_file(
        source, PASSWORD, config=config, key_file=None
    )
    assert encrypted_path.read_bytes()[4] == 0

    decrypted_path = decrypt_file_to_path(
        encrypted_path, PASSWORD, config=config, key_file=None
    )
    assert decrypted_path.read_bytes() == source.read_bytes()


def test_explicit_key_file_is_used_and_never_closed_on_success(tmp_path):
    source = tmp_path / "document.txt"
    source.write_bytes(b"explicit key")
    key_file = KeyFile.generate(tmp_path / "explicit.key")

    encrypted_path = encrypt_file(
        source, PASSWORD, None, None, CONFIG, key_file
    )
    decrypted_path = decrypt_file_to_path(
        encrypted_path, PASSWORD, None, None, CONFIG, key_file
    )

    assert encrypted_path.read_bytes()[4] == 1
    assert decrypted_path.read_bytes() == source.read_bytes()
    assert not key_file.is_closed
    key_file.close()


def test_configured_key_file_is_closed_after_derivation_error(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"secret")
    key_path = tmp_path / "configured.key"
    KeyFile.generate(key_path).close()
    config = _config_with_key_file(key_path)
    loaded = []
    original_load = KeyFile.load

    def track_load(path):
        key_file = original_load(path)
        loaded.append(key_file)
        return key_file

    error = KeyFileStateError("derivation key state failed")

    def fail_derivation(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(KeyFile, "load", track_load)
    monkeypatch.setattr(EncryptionKeyDerivator, "derive", fail_derivation)

    with pytest.raises(KeyFileStateError) as raised:
        encrypt_file(source, PASSWORD, config=config)

    assert raised.value is error
    assert len(loaded) == 1
    assert loaded[0].is_closed


def test_key_file_close_error_does_not_mask_active_authentication_error(
    tmp_path, monkeypatch, caplog
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"secret")
    key_path = tmp_path / "configured.key"
    KeyFile.generate(key_path).close()
    config = _config_with_key_file(key_path)
    error = KeyFileStateError("original authentication error")

    def fail_derivation(*_args, **_kwargs):
        raise error

    def fail_close(_key_file):
        raise OSError("close failed")

    monkeypatch.setattr(EncryptionKeyDerivator, "derive", fail_derivation)
    monkeypatch.setattr(KeyFile, "close", fail_close)

    with pytest.raises(KeyFileStateError) as raised:
        encrypt_file(source, PASSWORD, config=config)

    assert raised.value is error
    assert "Could not close a loaded key file" in caplog.text


@pytest.mark.parametrize("operation", ["encrypt", "decrypt"])
def test_explicit_key_file_is_not_closed_after_operation_error(
    tmp_path, monkeypatch, operation
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"explicit key lifecycle")
    key_file = KeyFile.generate(tmp_path / "explicit.key")
    encrypted_path = encrypt_file(
        source, PASSWORD, config=CONFIG, key_file=key_file
    )

    error = KeyFileStateError("explicit key state failed")

    def fail_derivation(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(EncryptionKeyDerivator, "derive", fail_derivation)
    with pytest.raises(KeyFileStateError) as raised:
        if operation == "encrypt":
            encrypt_file(source, PASSWORD, config=CONFIG, key_file=key_file)
        else:
            decrypt_file_to_path(
                encrypted_path, PASSWORD, config=CONFIG, key_file=key_file
            )

    assert raised.value is error
    assert not key_file.is_closed
    key_file.close()


@pytest.mark.parametrize("operation", ["encrypt", "decrypt"])
def test_file_cipher_rejects_non_key_file_values(tmp_path, operation):
    source = tmp_path / "document.txt"
    source.write_bytes(b"explicit key")
    key_file = KeyFile.generate(tmp_path / "explicit.key")
    encrypted_path = encrypt_file(
        source, PASSWORD, config=CONFIG, key_file=key_file
    )
    key_file.close()
    invalid_key_file = cast(KeyFile, object())

    with pytest.raises(ValidationError, match="KeyFile object"):
        if operation == "encrypt":
            encrypt_file(
                source, PASSWORD, config=CONFIG, key_file=invalid_key_file
            )
        else:
            decrypt_file_to_path(
                encrypted_path,
                PASSWORD,
                config=CONFIG,
                key_file=invalid_key_file,
            )


def test_decrypt_does_not_load_configured_key_file_when_header_flag_is_zero(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"no key required")
    encrypted_path = encrypt_file(source, PASSWORD, config=CONFIG)
    config = _config_with_key_file(tmp_path / "missing.key")

    def unexpected_load(_path):
        raise AssertionError("header flag zero must skip configured loading")

    monkeypatch.setattr(KeyFile, "load", unexpected_load)

    decrypted_path = decrypt_file_to_path(
        encrypted_path, PASSWORD, config=config
    )
    assert decrypted_path.read_bytes() == source.read_bytes()


def test_decrypt_explicit_none_and_missing_key_file_when_required(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"requires key")
    key_file = KeyFile.generate(tmp_path / "explicit.key")
    encrypted_path = encrypt_file(
        source, PASSWORD, config=CONFIG, key_file=key_file
    )
    key_file.close()

    with pytest.raises(ValidationError, match="key file is required"):
        decrypt_file_to_path(
            encrypted_path, PASSWORD, config=CONFIG, key_file=None
        )
    with pytest.raises(ValidationError, match="key file is required"):
        decrypt_file_to_path(encrypted_path, PASSWORD, config=CONFIG)


@pytest.mark.parametrize("wrong_password", [False, True])
def test_configured_key_file_is_closed_after_decryption_success_or_error(
    tmp_path, monkeypatch, wrong_password
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"decryption lifecycle")
    key_path = tmp_path / "configured.key"
    key_file = KeyFile.generate(key_path)
    encrypted_path = encrypt_file(
        source, PASSWORD, config=CONFIG, key_file=key_file
    )
    key_file.close()
    config = _config_with_key_file(key_path)
    loaded = []
    original_load = KeyFile.load

    def track_load(path):
        loaded_key_file = original_load(path)
        loaded.append(loaded_key_file)
        return loaded_key_file

    monkeypatch.setattr(KeyFile, "load", track_load)
    password = "incorrect" if wrong_password else PASSWORD

    if wrong_password:
        with pytest.raises(IntegrityError):
            decrypt_file_to_path(encrypted_path, password, config=config)
    else:
        decrypted_path = decrypt_file_to_path(
            encrypted_path, password, config=config
        )
        assert decrypted_path.read_bytes() == source.read_bytes()

    assert len(loaded) == 1
    assert loaded[0].is_closed


def test_decrypt_preserves_authentication_exception_and_closes_loaded_key(
    tmp_path, monkeypatch
):
    source = tmp_path / "document.txt"
    source.write_bytes(b"authentication error")
    key_path = tmp_path / "configured.key"
    key_file = KeyFile.generate(key_path)
    encrypted_path = encrypt_file(
        source, PASSWORD, config=CONFIG, key_file=key_file
    )
    key_file.close()
    config = _config_with_key_file(key_path)
    loaded = []
    original_load = KeyFile.load

    def track_load(path):
        loaded_key_file = original_load(path)
        loaded.append(loaded_key_file)
        return loaded_key_file

    error = KeyFileStateError("authentication state failed")

    def fail_decryption(*_args, **_kwargs):
        if False:
            yield b""
        raise error

    monkeypatch.setattr(KeyFile, "load", track_load)
    monkeypatch.setattr(file_cipher, "decrypt_stream", fail_decryption)

    with pytest.raises(KeyFileStateError) as raised:
        decrypt_file_to_path(encrypted_path, PASSWORD, config=config)

    assert raised.value is error
    assert len(loaded) == 1
    assert loaded[0].is_closed


def test_decrypt_incomplete_header_is_validated_without_loading_key_file(
    tmp_path, monkeypatch
):
    encrypted_path = tmp_path / "truncated.bin"
    encrypted_path.write_bytes(b"CRP1\x01")
    config = _config_with_key_file(tmp_path / "missing.key")

    def unexpected_load(_path):
        raise AssertionError("an incomplete header must not load a key file")

    monkeypatch.setattr(KeyFile, "load", unexpected_load)

    with pytest.raises(HeaderError, match="too short"):
        decrypt_file_to_path(encrypted_path, PASSWORD, config=config)
