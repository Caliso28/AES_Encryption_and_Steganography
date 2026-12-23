import errno
import multiprocessing
import os
import platform
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

import authentification
from authentification import key_file
from authentification.exceptions import (
    KeyFileAlreadyExistsError,
    KeyFileIOError,
    KeyFileStateError,
    KeyFileValidationError,
)
from authentification.key_file import KeyFile


def test_key_file_is_exported_from_authentification_package():
    assert authentification.KeyFile is KeyFile


def _generate_at_barrier(path, release, ready, results):
    ready.put(None)
    if not release.wait(timeout=15):
        raise TimeoutError("Publication race was not released")
    try:
        with KeyFile.generate(path) as key:
            results.put(("generated", key._get_secret()))
    except KeyFileAlreadyExistsError:
        results.put(("occupied", None))


def test_generate_and_load_key_file(tmp_path):
    path = tmp_path / "key.bin"

    generated = KeyFile.generate(path)
    secret = generated._get_secret()

    assert len(secret) == 32
    assert path.read_bytes() == secret
    assert generated.path == path

    loaded = KeyFile.load(path)
    assert loaded._get_secret() == secret
    loaded.close()
    generated.close()
    assert loaded.is_closed
    assert generated.is_closed
    with pytest.raises(KeyFileStateError, match="closed"):
        loaded.__enter__()


def test_generate_does_not_replace_an_existing_key_file(tmp_path):
    path = tmp_path / "key.bin"
    generated = KeyFile.generate(path)
    original_contents = path.read_bytes()

    with pytest.raises(KeyFileAlreadyExistsError) as error:
        KeyFile.generate(path)

    assert isinstance(error.value.__cause__, FileExistsError)
    assert path.read_bytes() == original_contents
    assert list(tmp_path.glob(".key-*")) == []
    generated.close()


def test_generate_does_not_replace_an_existing_directory(tmp_path):
    destination = tmp_path / "key-directory"
    destination.mkdir()

    with pytest.raises(KeyFileAlreadyExistsError) as error:
        KeyFile.generate(destination)

    assert isinstance(error.value.__cause__, FileExistsError)
    assert destination.is_dir()
    assert list(tmp_path.glob(".key-*")) == []


def test_windows_concurrent_generation_publishes_exactly_one_key(tmp_path):
    if platform.system() != "Windows":
        pytest.skip("Windows rename no-replace behavior")

    context = multiprocessing.get_context("spawn")
    release = context.Event()
    ready = context.Queue()
    results = context.Queue()
    destination = tmp_path / "raced-key.bin"
    processes = [
        context.Process(
            target=_generate_at_barrier,
            args=(destination, release, ready, results),
        )
        for _ in range(2)
    ]
    started_processes = []

    try:
        for process in processes:
            process.start()
            started_processes.append(process)
        for _ in processes:
            ready.get(timeout=15)
        release.set()

        outcomes = [results.get(timeout=15) for _ in started_processes]
        for process in started_processes:
            process.join(timeout=15)

        assert all(process.exitcode == 0 for process in started_processes)
        assert sorted(outcome[0] for outcome in outcomes) == [
            "generated",
            "occupied",
        ]
        generated_secret = next(
            secret for result, secret in outcomes if result == "generated"
        )
        assert destination.read_bytes() == generated_secret
        assert list(tmp_path.glob(".key-*")) == []
    finally:
        release.set()
        for process in started_processes:
            if process.is_alive():
                process.terminate()
            process.join()
        ready.close()
        results.close()


def test_paths_must_not_be_empty_or_whitespace_and_can_contain_spaces(
    tmp_path,
):
    for invalid_path in ("", " \t\n"):
        with pytest.raises(KeyFileValidationError, match="non-empty"):
            KeyFile.generate(invalid_path)
        with pytest.raises(KeyFileValidationError, match="non-empty"):
            KeyFile.load(invalid_path)

    path = tmp_path / "key file.bin"
    generated = KeyFile.generate(path)
    loaded = KeyFile.load(path)

    assert loaded._get_secret() == generated._get_secret()
    loaded.close()
    generated.close()


def test_load_wraps_filesystem_errors_and_keeps_the_cause(tmp_path):
    with pytest.raises(KeyFileIOError) as error:
        KeyFile.load(tmp_path / "missing-key.bin")

    assert isinstance(error.value.__cause__, FileNotFoundError)


def test_load_handles_partial_reads(tmp_path, monkeypatch):
    path = tmp_path / "key.bin"
    path.write_bytes(b"x" * 32)
    original_read = os.read
    reads = []

    def partial_read(descriptor, length):
        reads.append(length)
        return original_read(descriptor, min(length, 5))

    monkeypatch.setattr(key_file.os, "read", partial_read)

    loaded = KeyFile.load(path)

    assert len(reads) > 1
    assert loaded._get_secret() == b"x" * 32
    loaded.close()


def test_load_does_not_guarantee_a_snapshot_when_file_changes(tmp_path, monkeypatch):
    path = tmp_path / "key.bin"
    original_secret = bytes(range(32))
    replacement_secret = bytes(reversed(range(32)))
    path.write_bytes(original_secret)
    original_read = os.read
    first_read = True

    def modify_after_first_read(descriptor, length):
        nonlocal first_read
        if first_read:
            first_read = False
            data = original_read(descriptor, min(length, 16))
            path.write_bytes(replacement_secret)
            return data
        return original_read(descriptor, length)

    monkeypatch.setattr(key_file.os, "read", modify_after_first_read)

    if platform.system() == "Windows":
        with pytest.raises(KeyFileIOError):
            KeyFile.load(path)
    else:
        loaded = KeyFile.load(path)
        assert loaded._get_secret() == original_secret[:16] + replacement_secret[16:]
        loaded.close()


def test_load_rejects_a_key_file_truncated_during_read(tmp_path, monkeypatch):
    path = tmp_path / "key.bin"
    path.write_bytes(b"x" * 32)
    original_read = os.read
    first_read = True

    def truncate_after_first_read(descriptor, length):
        nonlocal first_read
        if first_read:
            first_read = False
            data = original_read(descriptor, min(length, 16))
            path.write_bytes(b"short")
            return data
        return original_read(descriptor, length)

    monkeypatch.setattr(key_file.os, "read", truncate_after_first_read)

    if platform.system() == "Windows":
        with pytest.raises(KeyFileIOError):
            KeyFile.load(path)
    else:
        with pytest.raises(KeyFileValidationError, match="exactly 32 bytes"):
            KeyFile.load(path)


def test_load_closes_descriptor_when_read_fails(tmp_path, monkeypatch):
    path = tmp_path / "key.bin"
    path.write_bytes(b"x" * 32)
    descriptors = []
    original_open = key_file._open_key_file_fd

    def track_open(candidate):
        descriptor = original_open(candidate)
        descriptors.append(descriptor)
        return descriptor

    def fail_read(_descriptor, _length):
        raise OSError("read failed")

    monkeypatch.setattr(key_file, "_open_key_file_fd", track_open)
    monkeypatch.setattr(key_file.os, "read", fail_read)

    with pytest.raises(KeyFileIOError, match="read the key file") as error:
        KeyFile.load(path)

    assert isinstance(error.value.__cause__, OSError)
    assert len(descriptors) == 1
    with pytest.raises(OSError):
        os.fstat(descriptors[0])


def test_load_rejects_a_key_file_with_an_invalid_length(tmp_path):
    path = tmp_path / "key.bin"
    path.write_bytes(b"short")

    with pytest.raises(KeyFileValidationError, match="exactly 32 bytes"):
        KeyFile.load(path)


def test_load_rejects_a_key_file_with_extra_bytes(tmp_path):
    path = tmp_path / "key.bin"
    path.write_bytes(b"x" * 33)

    with pytest.raises(KeyFileValidationError, match="exactly 32 bytes"):
        KeyFile.load(path)


def test_load_rejects_symbolic_links(tmp_path):
    target = tmp_path / "target.bin"
    link = tmp_path / "key.bin"
    target.write_bytes(b"x" * 32)
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symbolic links are unavailable: {error}")

    with pytest.raises(KeyFileValidationError, match="Symbolic links"):
        KeyFile.load(link)


def test_load_rejects_symlink_before_opening_on_all_platforms(
    tmp_path, monkeypatch
):
    def symbolic_link_info(path):
        del path
        return SimpleNamespace(st_mode=stat.S_IFLNK)

    monkeypatch.setattr(
        Path,
        "lstat",
        symbolic_link_info,
    )

    def unexpected_open(*args):
        del args
        pytest.fail("A symbolic link must not be opened")

    monkeypatch.setattr(key_file.os, "open", unexpected_open)

    with pytest.raises(KeyFileValidationError, match="Symbolic links"):
        KeyFile.load(tmp_path / "key.bin")


def test_load_rejects_fifo_without_blocking(tmp_path):
    make_fifo = getattr(os, "mkfifo", None)
    if make_fifo is None:
        pytest.skip("FIFO creation is unavailable")

    fifo = tmp_path / "key.fifo"
    make_fifo(fifo)

    with pytest.raises(KeyFileValidationError, match="regular files"):
        KeyFile.load(fifo)


def test_generated_key_file_uses_restrictive_posix_permissions(tmp_path):
    path = tmp_path / "key.bin"

    KeyFile.generate(path).close()

    if platform.system() != "Windows":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_windows_key_file_dacl_is_set_before_secret_write(
    tmp_path, monkeypatch
):
    writes = []
    original_write = os.write

    def create_with_private_dacl(directory):
        fd, name = key_file.tempfile.mkstemp(prefix=".key-", dir=directory)
        assert os.fstat(fd).st_size == 0
        writes.append("create")
        return fd, Path(name)

    def track_write(fd, data):
        writes.append("write")
        return original_write(fd, data)

    monkeypatch.setattr(key_file.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        key_file, "_create_windows_key_file", create_with_private_dacl
    )
    monkeypatch.setattr(key_file.os, "write", track_write)

    generated = KeyFile.generate(tmp_path / "key.bin")

    assert writes[0] == "create"
    assert writes[1] == "write"
    generated.close()


def test_key_file_rejects_direct_construction_and_state_changes(tmp_path):
    path = tmp_path / "key.bin"

    with pytest.raises(TypeError, match="generate\\(\\).*load"):
        KeyFile(path, b"x" * 32)

    key = KeyFile.generate(path)
    with pytest.raises(AttributeError, match="read-only"):
        key._path = tmp_path / "other.bin"
    with pytest.raises(AttributeError, match="read-only"):
        key._secret = b"y" * 32
    with pytest.raises(AttributeError, match="read-only"):
        del key._path

    key.close()
    assert key.is_closed

    with pytest.raises(TypeError, match="cannot be subclassed"):
        type(
            "MutableKeyFile",
            (KeyFile,),
            {"__slots__": ("extra_state",)},
        )


def test_constructor_validates_secret_type_and_length(tmp_path):
    token = key_file._CONSTRUCTION_TOKEN

    with pytest.raises(KeyFileValidationError, match="must be bytes"):
        KeyFile(
            tmp_path / "key.bin",
            cast(bytes, "x" * 32),
            _token=token,
        )
    with pytest.raises(KeyFileValidationError, match="exactly 32 bytes"):
        KeyFile(tmp_path / "key.bin", b"x" * 31, _token=token)


def test_generate_preserves_publication_error_when_cleanup_fails(
    tmp_path, monkeypatch, caplog
):
    temporary_paths = []
    original_unlink = Path.unlink

    def fail_publication(source, destination):
        del destination
        temporary_paths.append(Path(source))
        raise OSError("publication failed")

    def fail_unlink(path, *args, **kwargs):
        if path in temporary_paths:
            raise PermissionError("temporary file is locked")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(key_file, "_publish_key_file", fail_publication)
    monkeypatch.setattr(Path, "unlink", fail_unlink)

    with pytest.raises(KeyFileIOError, match="write or publish") as error:
        KeyFile.generate(tmp_path / "key.bin")

    assert isinstance(error.value.__cause__, OSError)
    assert "Could not remove temporary key file" in caplog.text
    assert len(temporary_paths) == 1
    assert temporary_paths[0].exists()

    monkeypatch.undo()
    original_unlink(temporary_paths[0])


def test_generate_closes_descriptor_when_write_fails(tmp_path, monkeypatch):
    descriptors = []

    def fail_write(descriptor, _data):
        del _data
        descriptors.append(descriptor)
        raise OSError("write failed")

    monkeypatch.setattr(key_file.os, "write", fail_write)

    with pytest.raises(
        KeyFileIOError, match="write or synchronize"
    ) as error:
        KeyFile.generate(tmp_path / "key.bin")

    assert isinstance(error.value.__cause__, OSError)
    assert len(descriptors) == 1
    with pytest.raises(OSError):
        os.fstat(descriptors[0])
    assert list(tmp_path.glob(".key-*")) == []


def test_generate_handles_partial_writes(tmp_path, monkeypatch):
    original_write = os.write
    write_lengths = []

    def partial_write(descriptor, data):
        chunk = data[:3]
        write_lengths.append(len(chunk))
        return original_write(descriptor, chunk)

    monkeypatch.setattr(key_file.os, "write", partial_write)

    generated = KeyFile.generate(tmp_path / "key.bin")

    assert len(write_lengths) > 1
    assert len(generated._get_secret()) == 32
    assert (tmp_path / "key.bin").read_bytes() == generated._get_secret()
    generated.close()


@pytest.mark.parametrize(
    ("failure_stage", "message"),
    [
        ("write", "write or synchronize"),
        ("fsync", "write or synchronize"),
        ("close", "close the temporary key file"),
    ],
)
def test_generate_cleans_up_and_closes_descriptor_on_io_failure(
    tmp_path, monkeypatch, failure_stage, message
):
    descriptors = []
    original_write = os.write
    original_close = os.close
    close_failed = False

    def track_write(descriptor, data):
        descriptors.append(descriptor)
        if failure_stage == "write":
            return 0
        return original_write(descriptor, data)

    monkeypatch.setattr(key_file.os, "write", track_write)

    if failure_stage == "fsync":
        def fail_fsync(_descriptor):
            raise OSError("fsync failed")

        monkeypatch.setattr(key_file.os, "fsync", fail_fsync)
    elif failure_stage == "close":
        def close_then_fail(descriptor):
            nonlocal close_failed
            result = original_close(descriptor)
            if descriptor in descriptors and not close_failed:
                close_failed = True
                raise OSError("close failed")
            return result

        monkeypatch.setattr(key_file.os, "close", close_then_fail)

    with pytest.raises(KeyFileIOError, match=message) as error:
        KeyFile.generate(tmp_path / "key.bin")

    assert isinstance(error.value.__cause__, OSError)
    assert len(descriptors) == 1
    with pytest.raises(OSError):
        os.fstat(descriptors[0])
    assert not (tmp_path / "key.bin").exists()
    assert list(tmp_path.glob(".key-*")) == []


def test_windows_private_dacl_is_passed_to_create_file(
    monkeypatch,
):
    if platform.system() != "Windows":
        pytest.skip("Windows DACL creation test")

    import ctypes
    import msvcrt
    from ctypes import wintypes

    converted = []
    create_calls = []
    open_osfhandle_calls = []

    class FakeFunction:
        def __init__(self, function):
            self.function = function

        def __call__(self, *args):
            return self.function(*args)

    def convert(sddl, revision, descriptor_pointer, size_pointer):
        del size_pointer
        converted.append((sddl, revision))
        descriptor = ctypes.cast(
            descriptor_pointer, ctypes.POINTER(ctypes.c_void_p)
        ).contents
        descriptor.value = 0x1234
        return 1

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("length", wintypes.DWORD),
            ("security_descriptor", ctypes.c_void_p),
            ("inherit_handle", wintypes.BOOL),
        ]

    def create_file(
        path,
        access,
        sharing,
        security_attributes_pointer,
        disposition,
        flags,
        template,
    ):
        security_attributes = ctypes.cast(
            security_attributes_pointer,
            ctypes.POINTER(SecurityAttributes),
        ).contents
        create_calls.append(
            (
                path,
                access,
                sharing,
                security_attributes.length,
                security_attributes.security_descriptor,
                security_attributes.inherit_handle,
                disposition,
                flags,
                template,
            )
        )
        return 0x4321

    def close_handle(_handle):
        return 1

    def local_free(descriptor):
        del descriptor
        return None

    def open_osfhandle(handle, flags):
        open_osfhandle_calls.append((handle, flags))
        return 42

    monkeypatch.setattr(msvcrt, "open_osfhandle", open_osfhandle)
    native_api = SimpleNamespace(
        ConvertStringSecurityDescriptorToSecurityDescriptorW=FakeFunction(
            convert
        ),
        CreateFileW=FakeFunction(create_file),
        CloseHandle=FakeFunction(close_handle),
        LocalFree=FakeFunction(local_free),
    )

    def fake_windll(_name, **kwargs):
        del kwargs
        return native_api

    monkeypatch.setattr(ctypes, "WinDLL", fake_windll)

    fd, temporary_path = key_file._create_windows_key_file(
        Path("key-directory")
    )

    assert converted == [("D:P(A;;FA;;;OW)(A;;FA;;;SY)", 1)]
    assert fd == 42
    assert temporary_path.parent == Path("key-directory")
    assert create_calls[0][1:] == (
        0x80000000 | 0x40000000,
        0,
        ctypes.sizeof(SecurityAttributes),
        0x1234,
        0,
        1,
        0x00000080,
        None,
    )
    assert create_calls[0][0].startswith("key-directory\\.key-")
    assert open_osfhandle_calls == [
        (0x4321, os.O_RDWR | os.O_BINARY | os.O_NOINHERIT)
    ]


def test_windows_generated_key_file_has_a_protected_private_dacl(tmp_path):
    if platform.system() != "Windows":
        pytest.skip("Windows DACL verification")

    import ctypes
    import msvcrt
    from ctypes import wintypes

    class AclSizeInformation(ctypes.Structure):
        _fields_ = [
            ("ace_count", wintypes.DWORD),
            ("acl_bytes_in_use", wintypes.DWORD),
            ("acl_bytes_free", wintypes.DWORD),
        ]

    path = tmp_path / "key.bin"
    generated = KeyFile.generate(path)
    generated.close()
    fd = key_file._open_windows_key_file_fd(path)
    security_descriptor = ctypes.c_void_p()
    dacl = ctypes.c_void_p()

    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        get_security_info = advapi32.GetSecurityInfo
        get_security_info.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        get_security_info.restype = wintypes.DWORD
        status = get_security_info(
            msvcrt.get_osfhandle(fd),
            1,
            0x00000004,
            None,
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(security_descriptor),
        )
        if status != 0:
            raise ctypes.WinError(status)

        get_control = advapi32.GetSecurityDescriptorControl
        get_control.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.WORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        get_control.restype = wintypes.BOOL
        control = wintypes.WORD()
        revision = wintypes.DWORD()
        assert get_control(
            security_descriptor,
            ctypes.byref(control),
            ctypes.byref(revision),
        )
        assert control.value & 0x1000

        get_acl_information = advapi32.GetAclInformation
        get_acl_information.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        get_acl_information.restype = wintypes.BOOL
        acl_information = AclSizeInformation()
        assert get_acl_information(
            dacl,
            ctypes.byref(acl_information),
            ctypes.sizeof(acl_information),
            2,
        )
        assert acl_information.ace_count == 2
    finally:
        if security_descriptor.value:
            local_free = ctypes.WinDLL("kernel32").LocalFree
            local_free.argtypes = [ctypes.c_void_p]
            local_free.restype = ctypes.c_void_p
            local_free(security_descriptor)
        os.close(fd)


@pytest.mark.parametrize(
    ("file_attributes", "conversion_fails"),
    [(0, True), (0x00000400, False)],
)
def test_windows_open_reparse_rejection_and_handle_cleanup(
    monkeypatch, caplog, file_attributes, conversion_fails
):
    if platform.system() != "Windows":
        pytest.skip("Windows handle conversion test")

    import ctypes
    import msvcrt

    handle = 0x1234
    closed_handles = []
    open_flags = []
    converted_handles = []

    class FakeFunction:
        def __init__(self, function):
            self.function = function

        def __call__(self, *args):
            return self.function(*args)

    def create_file(
        _path, _access, _sharing, _security, _disposition, flags, _template
    ):
        del _path, _access, _sharing, _security, _disposition, _template
        open_flags.append(flags)
        return handle

    def get_file_type(_handle):
        del _handle
        return 1

    def get_file_info(_handle, info_pointer):
        del _handle
        ctypes.cast(
            info_pointer, ctypes.POINTER(ctypes.c_uint32)
        ).contents.value = file_attributes
        return 1

    def close_handle(closing_handle):
        closed_handles.append(closing_handle)
        ctypes.set_last_error(5)
        return 0

    def fail_conversion(conversion_handle, _flags):
        del _flags
        converted_handles.append(conversion_handle)
        raise OSError("descriptor conversion failed")

    native_api = SimpleNamespace(
        CreateFileW=FakeFunction(create_file),
        GetFileType=FakeFunction(get_file_type),
        GetFileInformationByHandle=FakeFunction(get_file_info),
        CloseHandle=FakeFunction(close_handle),
    )

    def fake_windll(_name, **kwargs):
        del _name, kwargs
        return native_api

    monkeypatch.setattr(ctypes, "WinDLL", fake_windll)
    monkeypatch.setattr(msvcrt, "open_osfhandle", fail_conversion)

    if conversion_fails:
        with pytest.raises(OSError, match="descriptor conversion failed"):
            key_file._open_windows_key_file_fd(Path("key.bin"))
    else:
        with pytest.raises(KeyFileValidationError, match="reparse points"):
            key_file._open_windows_key_file_fd(Path("key.bin"))

    assert open_flags[0] & 0x00200000
    assert closed_handles == [handle]
    assert converted_handles == ([handle] if conversion_fails else [])
    assert "WinError 5" in caplog.text


@pytest.mark.parametrize("failure_point", ["file_type", "file_info"])
def test_windows_open_closes_handle_when_metadata_query_fails(
    monkeypatch, failure_point
):
    if platform.system() != "Windows":
        pytest.skip("Windows handle test")

    import ctypes
    import msvcrt

    handle = 0x1234
    closed_handles = []

    class FakeFunction:
        def __init__(self, function):
            self.function = function

        def __call__(self, *args):
            return self.function(*args)

    def create_file(*_args):
        return handle

    def get_file_type(_handle):
        del _handle
        if failure_point == "file_type":
            ctypes.set_last_error(5)
            return 0
        return 1

    def get_file_info(_handle, _info_pointer):
        del _handle, _info_pointer
        if failure_point == "file_info":
            ctypes.set_last_error(5)
            return 0
        return 1

    def close_handle(closing_handle):
        closed_handles.append(closing_handle)
        return 1

    native_api = SimpleNamespace(
        CreateFileW=FakeFunction(create_file),
        GetFileType=FakeFunction(get_file_type),
        GetFileInformationByHandle=FakeFunction(get_file_info),
        CloseHandle=FakeFunction(close_handle),
    )

    def fake_windll(_name, **kwargs):
        del _name, kwargs
        return native_api

    def unexpected_conversion(*_args):
        pytest.fail("A failed metadata query must not transfer the handle")

    monkeypatch.setattr(ctypes, "WinDLL", fake_windll)
    monkeypatch.setattr(msvcrt, "open_osfhandle", unexpected_conversion)

    with pytest.raises(OSError):
        key_file._open_windows_key_file_fd(Path("key.bin"))

    assert closed_handles == [handle]


def test_generate_syncs_parent_directory_after_publication(tmp_path, monkeypatch):
    synced_directories = []
    monkeypatch.setattr(
        key_file,
        "_fsync_directory",
        lambda directory: synced_directories.append(directory),
    )

    generated = KeyFile.generate(tmp_path / "key.bin")
    generated.close()

    assert synced_directories == [tmp_path]


def test_directory_sync_reports_unsupported_filesystem(tmp_path, monkeypatch):
    directory_fd = os.open(
        tmp_path / "fd", os.O_CREAT | os.O_RDWR, 0o600
    )
    monkeypatch.setattr(key_file.platform, "system", lambda: "Linux")

    def open_directory(*args):
        del args
        return directory_fd

    monkeypatch.setattr(key_file.os, "open", open_directory)

    def unsupported_sync(_file_descriptor):
        del _file_descriptor
        raise OSError(errno.EINVAL, "directory syncing is unsupported")

    monkeypatch.setattr(key_file.os, "fsync", unsupported_sync)

    assert key_file._fsync_directory(tmp_path) is False
    with pytest.raises(OSError):
        os.fstat(directory_fd)


def test_directory_close_failure_does_not_hide_successful_sync(
    tmp_path, monkeypatch, caplog
):
    monkeypatch.setattr(key_file.platform, "system", lambda: "Linux")

    def fake_open(*args):
        del args
        return 123

    def successful_fsync(descriptor):
        del descriptor

    monkeypatch.setattr(key_file.os, "open", fake_open)
    monkeypatch.setattr(key_file.os, "fsync", successful_fsync)

    def fail_close(descriptor):
        del descriptor
        raise OSError("close failed")

    monkeypatch.setattr(key_file.os, "close", fail_close)

    assert key_file._fsync_directory(tmp_path) is True
    assert "was synchronized, but its descriptor could not be closed" in (
        caplog.text
    )


def test_temporary_cleanup_failure_after_publication_is_only_a_warning(
    tmp_path, monkeypatch, caplog
):
    if platform.system() == "Windows":
        pytest.skip("Atomic rename consumes the temporary file on Windows")

    path = tmp_path / "key.bin"
    original_unlink = Path.unlink
    temporary_paths = []

    def fail_temporary_unlink(candidate, *args, **kwargs):
        if candidate.name.startswith(".key-"):
            temporary_paths.append(candidate)
            raise PermissionError("temporary file is locked")
        return original_unlink(candidate, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_temporary_unlink)

    generated = KeyFile.generate(path)

    assert len(generated._get_secret()) == 32
    assert path.read_bytes() == generated._get_secret()
    assert len(temporary_paths) == 1
    assert temporary_paths[0].exists()
    assert "Could not remove temporary key file" in caplog.text

    monkeypatch.undo()
    original_unlink(temporary_paths[0])
    generated.close()


def test_directory_sync_error_is_reported_without_reversing_publication(
    tmp_path, monkeypatch, caplog
):
    path = tmp_path / "key.bin"

    def fail_directory_sync(directory):
        del directory
        raise OSError("directory sync failed")

    monkeypatch.setattr(key_file, "_fsync_directory", fail_directory_sync)

    generated = KeyFile.generate(path)

    assert len(path.read_bytes()) == 32
    assert path.read_bytes() == generated._get_secret()
    assert list(tmp_path.glob(".key-*")) == []
    assert "directory sync failed" in caplog.text
    generated.close()
