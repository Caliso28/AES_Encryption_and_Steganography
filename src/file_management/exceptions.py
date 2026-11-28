"""Exceptions raised by atomic output and output-name operations.

Every public file-management exception derives from :class:`FileManagementError`.
"""


class FileManagementError(Exception):
    """Base class for file-management failures.

    Callers may catch this class for all invalid names, invalid state
    transitions, temporary-file creation failures, and publication failures.
    """

    pass


class InvalidOutputNameError(FileManagementError):
    """A requested output name is unsafe or is not a plain filename.

    Raised for empty names, reserved names, invalid characters, paths,
    extensions when disallowed, or component names exceeding the length limit.
    """

    pass


class InvalidAttemptError(FileManagementError):
    """A collision-attempt number is not a positive integer.

    Boolean values are rejected as integers, and attempt values below one are
    also invalid.
    """

    pass


class AtomicOutputStateError(FileManagementError):
    """An atomic output operation was used in an invalid lifecycle state.

    This includes opening an output more than once and committing before entry,
    after commit, or outside an active context.
    """

    pass


class OutputCreationError(FileManagementError):
    """The temporary output file could not be created.

    The destination directory or temporary-file permissions may be invalid,
    or the filesystem operation may have failed.
    """

    pass


class OutputPublicationError(FileManagementError):
    """The completed output could not be synchronized or published.

    Raised for flush, sync, close, or collision-safe hard-link publication
    failures. It does not indicate that an existing destination was replaced.
    """

    pass
