"""Generic helpers for constructing output file names."""

from pathlib import Path, PureWindowsPath
import re

from .exceptions import InvalidAttemptError, InvalidOutputNameError


def build_output_path(
    destination_dir: str | Path,
    desired_filename: str,
    attempt: int,
) -> Path:
    """Build an output path candidate without accessing the filesystem.

    The first attempt preserves the requested filename. Later attempts insert
    ``(attempt - 1)`` before the extension. ``destination_dir`` is treated as
    the intended destination directory; it is not checked for existence or
    verified to be a directory.
    """
    if not isinstance(desired_filename, str) or not desired_filename:
        raise InvalidOutputNameError(
            "The desired filename must be a non-empty filename."
        )
    if len(desired_filename) > 255:
        raise InvalidOutputNameError(
            "The desired filename exceeds the Windows component limit."
        )
    if desired_filename.endswith((" ", ".")) or re.search(
        r'[<>:"/\\|?*\x00-\x1f]', desired_filename
    ):
        raise InvalidOutputNameError(
            "The desired filename contains characters invalid on Windows."
        )
    stem = desired_filename.split(".", 1)[0].rstrip(" .").upper()
    reserved_stem = re.match(
        r"^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])"
        r"(?:\.|$)",
        stem,
    )
    if reserved_stem:
        raise InvalidOutputNameError(
            "The desired filename uses a reserved Windows name."
        )

    filename = Path(desired_filename)
    windows_filename = PureWindowsPath(desired_filename)
    if (
        desired_filename in {".", ".."}
        or "/" in desired_filename
        or "\\" in desired_filename
        or filename.name != desired_filename
        or filename.is_absolute()
        or windows_filename.name != desired_filename
        or windows_filename.is_absolute()
        or windows_filename.drive
    ):
        raise InvalidOutputNameError(
            "The desired filename must not contain a path."
        )
    if (
        not isinstance(attempt, int)
        or isinstance(attempt, bool)
        or attempt < 1
    ):
        raise InvalidAttemptError(
            "The attempt number must be an integer greater than 0."
        )

    if attempt == 1:
        candidate_name = desired_filename
    else:
        stem, suffix = filename.stem, filename.suffix
        numbered_stem = re.search(r"\((\d+)\)$", stem)
        if numbered_stem:
            next_number = int(numbered_stem.group(1)) + attempt - 1
            stem = f"{stem[: numbered_stem.start()]}"
            candidate_name = f"{stem}({next_number}){suffix}"
        else:
            candidate_name = f"{stem}({attempt - 1}){suffix}"

    if len(candidate_name) > 255:
        raise InvalidOutputNameError(
            "The generated filename exceeds the Windows component limit."
        )

    return Path(destination_dir) / candidate_name
