import pytest

from file_management.exceptions import (
    InvalidAttemptError,
    InvalidOutputNameError,
)
from file_management.naming import build_output_path


@pytest.mark.parametrize(
    ("desired_filename", "attempt", "expected_name"),
    [
        ("document_encrypted.txt", 1, "document_encrypted.txt"),
        ("document_encrypted.txt", 2, "document_encrypted(1).txt"),
        ("document_encrypted(1).txt", 2, "document_encrypted(2).txt"),
        ("photo_stego.bmp", 3, "photo_stego(2).bmp"),
        ("archive", 3, "archive(2)"),
        ("archive.tar.gz", 2, "archive.tar(1).gz"),
        (".env", 2, ".env(1)"),
    ],
)
def test_build_output_path_formats_candidate(
    tmp_path, desired_filename, attempt, expected_name
):
    assert (
        build_output_path(tmp_path, desired_filename, attempt)
        == tmp_path / expected_name
    )


def test_build_output_path_does_not_check_if_candidate_exists(tmp_path):
    existing_path = tmp_path / "document.txt"
    existing_path.touch()

    assert build_output_path(tmp_path, "document.txt", 1) == existing_path


@pytest.mark.parametrize("attempt", [0, -1, 1.5, True])
def test_build_output_path_rejects_invalid_attempt(tmp_path, attempt):
    with pytest.raises(InvalidAttemptError):
        build_output_path(tmp_path, "document.txt", attempt)


@pytest.mark.parametrize(
    "desired_filename",
    [
        "",
        ".",
        "..",
        "folder/document.txt",
        r"folder\document.txt",
        "C:document.txt",
        r"C:\Users\name\document.txt",
        r"\\server\share\document.txt",
        "document.",
        "document ",
        "name?.txt",
        'name".txt',
        "name<.txt",
        "name>.txt",
        "name|.txt",
        "name*.txt",
        "name\x1f.txt",
        "CON .txt",
        "PRN.archive.backup",
        "COM¹.log",
    ],
)
def test_build_output_path_rejects_paths_in_filename(
    tmp_path, desired_filename
):
    with pytest.raises(InvalidOutputNameError):
        build_output_path(tmp_path, desired_filename, 1)


@pytest.mark.parametrize(
    "desired_filename",
    [
        "CON",
        "con.txt",
        "PRN.bin",
        "Aux",
        "NUL.dat",
        "COM1",
        "com9.txt",
        "LPT1",
        "lpt9.bin",
    ],
)
def test_build_output_path_rejects_windows_reserved_or_invalid_names(
    tmp_path, desired_filename
):
    with pytest.raises(InvalidOutputNameError):
        build_output_path(tmp_path, desired_filename, 1)


def test_build_output_path_rejects_filename_over_windows_component_limit(
    tmp_path,
):
    with pytest.raises(InvalidOutputNameError, match="component limit"):
        build_output_path(tmp_path, "a" * 256, 1)


def test_build_output_path_rejects_numbered_name_over_windows_component_limit(
    tmp_path,
):
    with pytest.raises(InvalidOutputNameError, match="component limit"):
        build_output_path(tmp_path, "a" * 251 + ".txt", 2)
