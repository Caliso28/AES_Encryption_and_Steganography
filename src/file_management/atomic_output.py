"""Open a temporary file for atomic output."""

import logging
import os
import platform
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import IO

from .exceptions import (
    AtomicOutputStateError,
    FileManagementError,
    OutputCreationError,
    OutputPublicationError,
)
from .naming import build_output_path

_LOGGER = logging.getLogger(__name__)


class AtomicOutput:
    """Stage a binary output and optionally publish it once.

    An instance can be entered only once. Inside the context, write through
    ``stream`` and call ``commit`` at most once. Leaving without committing
    discards the temporary file; a successful commit publishes the output,
    which is not rolled back if an exception occurs later in the context.

    A synchronization or publication failure raises
    :class:`OutputPublicationError` and does not publish a destination.
    Context exit still attempts to remove the temporary file. If that removal
    fails, the failure is logged and suppressed, and ``temporary_path`` keeps
    the path so it can be inspected or removed manually. After a successful
    commit, a cleanup failure leaves the published output in place as well as
    the temporary file.
    """

    def __init__(
        self,
        destination_dir: str | Path,
        target_name: str,
    ) -> None:
        try:
            self.destination_dir = Path(destination_dir)
        except (TypeError, ValueError) as error:
            raise FileManagementError(
                "The destination directory is invalid."
            ) from error
        self.target_name = target_name
        build_output_path(self.destination_dir, target_name, 1)
        self.temporary_path: Path | None = None
        self.published_path: Path | None = None
        self._temporary: IO[bytes] | None = None

    @property
    def stream(self) -> IO[bytes] | None:
        return self._temporary

    def __enter__(self) -> "AtomicOutput":
        if (
            self._temporary is not None
            or self.temporary_path is not None
            or self.published_path is not None
        ):
            raise AtomicOutputStateError(
                "AtomicOutput is already open or committed."
            )
        try:
            temporary = NamedTemporaryFile(
                mode="w+b",
                dir=self.destination_dir,
                prefix=f".{self.target_name}.",
                suffix=".tmp",
                delete=False,
            )
        except OSError as error:
            raise OutputCreationError(
                "Unable to create the temporary output file."
            ) from error
        self.temporary_path = Path(temporary.name)
        self._temporary = temporary
        return self

    def commit(self) -> Path:
        """Flush, sync, and publish without replacing an existing path.

        This method is valid only once, while the context is open. It closes
        the stream before publishing. Raises ``OutputPublicationError`` if
        flushing, syncing, closing, or publication fails. POSIX uses a hard
        link, while Windows uses a same-directory rename. On failure, context
        exit attempts to remove the temporary file; an unlink failure is
        logged but does not replace the publication error, and
        ``temporary_path`` remains available for manual cleanup.
        """
        if self.published_path is not None:
            raise AtomicOutputStateError(
                "AtomicOutput has already been committed."
            )
        if self._temporary is None or self.temporary_path is None:
            raise AtomicOutputStateError(
                "AtomicOutput must be open before it can be committed."
            )
        temporary_path = self.temporary_path
        stream = self._temporary
        try:
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            self._temporary = None

            attempt = 1
            while True:
                final_path = build_output_path(
                    self.destination_dir, self.target_name, attempt
                )
                try:
                    if platform.system() == "Windows":
                        os.rename(temporary_path, final_path)
                    else:
                        os.link(temporary_path, final_path)
                except FileExistsError:
                    attempt += 1
                    continue
                self.published_path = final_path
                return final_path
        except (OSError, ValueError) as error:
            raise OutputPublicationError(
                "Unable to synchronize or publish the output file."
            ) from error

    def __exit__(
        self,
        exc_type: object,
        exc_value: object,
        traceback: object,
    ) -> None:
        """Close the stream and remove the temporary path on context exit.

        A close failure raises ``OutputPublicationError``. An unlink failure
        is instead logged and suppressed; in that case ``temporary_path`` is
        retained, and any already-published output remains untouched.
        """
        del exc_type, exc_value, traceback
        temporary = self._temporary
        try:
            if temporary is not None:
                try:
                    temporary.close()
                except OSError as error:
                    raise OutputPublicationError(
                        "Unable to close the temporary output file."
                    ) from error
        finally:
            self._temporary = None
            if self.temporary_path is not None:
                try:
                    self.temporary_path.unlink(missing_ok=True)
                except OSError as error:
                    if self.published_path is not None:
                        _LOGGER.warning(
                            "Could not remove temporary output %s after "
                            "publishing %s; manual cleanup may be required: "
                            "%s",
                            self.temporary_path,
                            self.published_path,
                            error,
                        )
                    else:
                        _LOGGER.warning(
                            "Could not remove temporary output %s; manual "
                            "cleanup may be required: %s",
                            self.temporary_path,
                            error,
                        )
                else:
                    self.temporary_path = None
