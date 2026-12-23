import platform
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from file_management import atomic_output
from file_management.atomic_output import AtomicOutput
from file_management.exceptions import (
    AtomicOutputStateError,
    OutputCreationError,
    OutputPublicationError,
)


def test_atomic_output_removes_temporary_file_without_commit(tmp_path):
    output = AtomicOutput(tmp_path, "result.bin")

    with output as opened_output:
        stream = opened_output.stream
        assert stream is not None
        temporary_path = opened_output.temporary_path
        assert temporary_path is not None
        assert temporary_path.exists()
        stream.write(b"content")
        stream.seek(0)
        assert stream.read() == b"content"

    assert stream.closed
    assert output.stream is None
    assert not temporary_path.exists()
    assert output.temporary_path is None


def test_atomic_output_commit_publishes_output(tmp_path):
    output = AtomicOutput(tmp_path, "result.bin")

    with output as opened_output:
        stream = opened_output.stream
        assert stream is not None
        content = b"\x00binary\xffcontent"
        stream.write(content)
        temporary_path = opened_output.temporary_path
        assert temporary_path is not None
        published_path = opened_output.commit()

    assert stream.closed
    assert published_path == tmp_path / "result.bin"
    assert output.published_path == published_path
    assert output.temporary_path is None
    assert not temporary_path.exists()
    assert published_path.read_bytes() == content


def test_atomic_output_commit_uses_second_name_after_collision(tmp_path):
    existing_path = tmp_path / "result.bin"
    existing_path.write_bytes(b"existing")
    output = AtomicOutput(tmp_path, "result.bin")

    with output as opened_output:
        stream = opened_output.stream
        assert stream is not None
        stream.write(b"new")
        published_path = opened_output.commit()

    assert published_path == tmp_path / "result(1).bin"
    assert existing_path.read_bytes() == b"existing"
    assert published_path.read_bytes() == b"new"


def test_atomic_output_commit_skips_multiple_collisions(tmp_path):
    for existing_name in ("result.bin", "result(1).bin", "result(2).bin"):
        (tmp_path / existing_name).write_bytes(b"existing")
    output = AtomicOutput(tmp_path, "result.bin")

    with output as opened_output:
        stream = opened_output.stream
        assert stream is not None
        stream.write(b"new")
        published_path = opened_output.commit()

    assert published_path == tmp_path / "result(3).bin"
    assert published_path.read_bytes() == b"new"


def test_atomic_output_commit_requires_open_context(tmp_path):
    output = AtomicOutput(tmp_path, "result.bin")

    with pytest.raises(AtomicOutputStateError, match="must be open"):
        output.commit()


def test_atomic_output_rejects_double_commit(tmp_path):
    output = AtomicOutput(tmp_path, "result.bin")

    with output as opened_output:
        stream = opened_output.stream
        assert stream is not None
        stream.write(b"content")
        published_path = opened_output.commit()
        with pytest.raises(
            AtomicOutputStateError, match="already been committed"
        ):
            opened_output.commit()

    assert published_path.exists()


def test_atomic_output_cleans_temporary_file_when_link_fails(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(atomic_output.platform, "system", lambda: "Linux")
    output = AtomicOutput(tmp_path, "result.bin")
    temporary_path = None

    def fail_link(_source, _destination):
        del _source, _destination
        raise OSError("hard links are unavailable")

    monkeypatch.setattr(atomic_output.os, "link", fail_link)
    with pytest.raises(
        OutputPublicationError, match="publish the output file"
    ) as error, output as opened_output:
        stream = opened_output.stream
        assert stream is not None
        stream.write(b"content")
        temporary_path = opened_output.temporary_path
        assert temporary_path is not None
        opened_output.commit()

    assert isinstance(error.value.__cause__, OSError)
    assert temporary_path is not None
    assert not temporary_path.exists()
    assert output.published_path is None
    assert output.temporary_path is None
    assert not (tmp_path / "result.bin").exists()


def test_atomic_output_cleans_temporary_file_when_fsync_fails(
    tmp_path, monkeypatch
):
    output = AtomicOutput(tmp_path, "result.bin")
    temporary_path = None

    def fail_fsync(_file_descriptor):
        del _file_descriptor
        raise OSError("sync failed")

    monkeypatch.setattr(atomic_output.os, "fsync", fail_fsync)
    with pytest.raises(
        OutputPublicationError, match="synchronize or publish"
    ) as error, output as opened_output:
        stream = opened_output.stream
        assert stream is not None
        stream.write(b"content")
        temporary_path = opened_output.temporary_path
        assert temporary_path is not None
        opened_output.commit()

    assert isinstance(error.value.__cause__, OSError)
    assert temporary_path is not None
    assert not temporary_path.exists()
    assert output.published_path is None
    assert not (tmp_path / "result.bin").exists()


def test_atomic_output_reports_temporary_cleanup_failure_after_publish(
    tmp_path, monkeypatch, caplog
):
    if platform.system() == "Windows":
        pytest.skip("Windows rename consumes the temporary file")
    output = AtomicOutput(tmp_path, "result.bin")
    original_unlink = Path.unlink

    with output as opened_output:
        stream = opened_output.stream
        assert stream is not None
        stream.write(b"content")
        temporary_path = opened_output.temporary_path
        assert temporary_path is not None

        def fail_temporary_unlink(path, missing_ok=False):
            if path == temporary_path:
                raise PermissionError("temporary file is locked")
            return original_unlink(path, missing_ok=missing_ok)

        monkeypatch.setattr(Path, "unlink", fail_temporary_unlink)
        published_path = opened_output.commit()

    assert published_path.exists()
    assert published_path.read_bytes() == b"content"
    assert output.published_path == published_path
    assert output.temporary_path == temporary_path
    assert temporary_path.exists()
    assert "after publishing" in caplog.text

    monkeypatch.undo()
    original_unlink(temporary_path)


def test_atomic_output_preserves_publication_error_when_cleanup_fails(
    tmp_path, monkeypatch, caplog
):
    monkeypatch.setattr(atomic_output.platform, "system", lambda: "Linux")
    output = AtomicOutput(tmp_path, "result.bin")
    original_unlink = Path.unlink
    temporary_path = None

    def fail_link(_source, _destination):
        raise OSError("hard links are unavailable")

    def fail_temporary_unlink(path, missing_ok=False):
        if path == temporary_path:
            raise PermissionError("temporary file is locked")
        return original_unlink(path, missing_ok=missing_ok)

    monkeypatch.setattr(atomic_output.os, "link", fail_link)
    monkeypatch.setattr(Path, "unlink", fail_temporary_unlink)

    with pytest.raises(OutputPublicationError, match="publish the output"):
        with output as opened_output:
            stream = opened_output.stream
            assert stream is not None
            stream.write(b"content")
            temporary_path = opened_output.temporary_path
            assert temporary_path is not None
            opened_output.commit()

    assert output.published_path is None
    assert output.temporary_path == temporary_path
    assert temporary_path is not None
    assert temporary_path.exists()
    assert not (tmp_path / "result.bin").exists()
    assert "manual cleanup may be required" in caplog.text

    monkeypatch.undo()
    original_unlink(temporary_path)


def test_atomic_output_removes_temporary_file_on_exception(tmp_path):
    output = AtomicOutput(tmp_path, "result.bin")
    stream = None
    temporary_path = None

    with pytest.raises(RuntimeError, match="processing failed"):
        with output as opened_output:
            stream = opened_output.stream
            assert stream is not None
            temporary_path = opened_output.temporary_path
            assert temporary_path is not None
            stream.write(b"partial")
            raise RuntimeError("processing failed")

    assert stream is not None
    assert temporary_path is not None
    assert stream.closed
    assert not temporary_path.exists()
    assert output.temporary_path is None
    assert output.published_path is None
    assert not (tmp_path / "result.bin").exists()


def test_atomic_output_publication_survives_later_exception(tmp_path):
    output = AtomicOutput(tmp_path, "result.bin")
    stream = None
    published_path = None

    with pytest.raises(RuntimeError, match="processing failed"):
        with output as opened_output:
            stream = opened_output.stream
            assert stream is not None
            stream.write(b"content")
            published_path = opened_output.commit()
            raise RuntimeError("processing failed")

    assert stream is not None
    assert published_path is not None
    assert stream.closed
    assert published_path.exists()
    assert published_path.read_bytes() == b"content"
    assert output.temporary_path is None


def test_atomic_output_rejects_double_entry(tmp_path):
    output = AtomicOutput(tmp_path, "result.bin")

    with output, pytest.raises(AtomicOutputStateError, match="already open"):
        output.__enter__()


def test_atomic_output_rejects_path_as_target_name(tmp_path):
    from file_management.exceptions import InvalidOutputNameError

    with pytest.raises(InvalidOutputNameError):
        AtomicOutput(tmp_path, "../result.bin")


def test_atomic_output_wraps_temporary_file_creation_failure(
    tmp_path, monkeypatch
):
    def fail_creation(**_kwargs):
        raise OSError("permission denied")

    monkeypatch.setattr(atomic_output, "NamedTemporaryFile", fail_creation)

    with pytest.raises(OutputCreationError) as error:
        with AtomicOutput(tmp_path, "result.bin"):
            pass

    assert isinstance(error.value.__cause__, OSError)


def test_atomic_output_concurrent_commits_publish_distinct_names(tmp_path):
    def publish(index):
        output = AtomicOutput(tmp_path, "shared.bin")
        with output as opened:
            stream = opened.stream
            assert stream is not None
            stream.write(str(index).encode("ascii"))
            return opened.commit()

    with ThreadPoolExecutor(max_workers=8) as executor:
        paths = list(executor.map(publish, range(8)))

    assert len(set(paths)) == 8
    assert all(path.exists() for path in paths)
    assert {path.read_bytes() for path in paths} == {
        str(index).encode("ascii") for index in range(8)
    }


@pytest.mark.parametrize(
    ("operation", "exception"),
    [
        ("flush", OSError("flush failed")),
        ("fsync", OSError("fsync failed")),
        ("close", OSError("close failed")),
        ("link", OSError("link failed")),
    ],
)
def test_atomic_output_publication_step_failures_leave_no_published_output(
    tmp_path, monkeypatch, operation, exception
):
    output = AtomicOutput(tmp_path, "result.bin")

    if operation == "flush":
        real_temporary = tmp_path / ".result.flush.tmp"
        real_temporary.touch()

        class FailingStream:
            name = str(real_temporary)

            def write(self, data):
                real_temporary.write_bytes(data)

            def flush(self):
                raise exception

            def fileno(self):
                return 1

            def close(self):
                pass

        monkeypatch.setattr(
            atomic_output,
            "NamedTemporaryFile",
            lambda **_kwargs: FailingStream(),
        )
    elif operation == "fsync":
        monkeypatch.setattr(
            atomic_output.os,
            "fsync",
            lambda _fd: (_ for _ in ()).throw(exception),
        )
    elif operation == "close":

        def fail_close(self):
            raise exception

        monkeypatch.setattr("tempfile._TemporaryFileWrapper.close", fail_close)
    else:
        monkeypatch.setattr(atomic_output.platform, "system", lambda: "Linux")
        monkeypatch.setattr(
            atomic_output.os,
            "link",
            lambda _source, _destination: (_ for _ in ()).throw(exception),
        )

    with pytest.raises(OutputPublicationError), output as opened:
        stream = opened.stream
        assert stream is not None
        stream.write(b"content")
        opened.commit()

    assert not (tmp_path / "result.bin").exists()
