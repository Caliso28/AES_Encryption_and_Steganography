"""Secure storage for a single 32-byte key file."""

from __future__ import annotations

import errno
import logging
import os
import platform
import secrets
import stat
import tempfile
from pathlib import Path
from typing import TypeVar, final

from config import AES_KEY_SIZE

from .exceptions import (
	KeyFileAlreadyExistsError,
	KeyFileIOError,
	KeyFileStateError,
	KeyFileValidationError,
)

_KEY_SIZE = AES_KEY_SIZE
_CONSTRUCTION_TOKEN = object()
_LOGGER = logging.getLogger(__name__)
_KeyFileType = TypeVar("_KeyFileType", bound="KeyFile")
_UNSUPPORTED_DIRECTORY_SYNC_ERRNOS = {
	errno.EINVAL,
	errno.ENOSYS,
	getattr(errno, "ENOTSUP", errno.EINVAL),
	getattr(errno, "EOPNOTSUPP", errno.EINVAL),
}


def _fsync_directory(directory: Path) -> bool | None:
	"""Return true if synced, false if unsupported, or None if not attempted."""
	if platform.system() == "Windows":
		return None

	flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
	try:
		directory_fd = os.open(directory, flags)
	except OSError as error:
		if error.errno in _UNSUPPORTED_DIRECTORY_SYNC_ERRNOS:
			return False
		raise
	try:
		os.fsync(directory_fd)
	except OSError as sync_error:
		try:
			os.close(directory_fd)
		except OSError as close_error:
			_LOGGER.warning(
				"Could not close parent-directory descriptor after fsync "
				"failed: %s",
				close_error,
			)
		if sync_error.errno in _UNSUPPORTED_DIRECTORY_SYNC_ERRNOS:
			return False
		raise

	try:
		os.close(directory_fd)
	except OSError as close_error:
		_LOGGER.warning(
			"Parent directory was synchronized, but its descriptor could "
			"not be closed: %s",
			close_error,
		)
	return True


def _coerce_path(path: str | os.PathLike[str]) -> Path:
	try:
		path_value = os.fspath(path)
	except (TypeError, ValueError) as error:
		raise KeyFileValidationError("Invalid key-file path") from error
	if (
		not isinstance(path_value, str)
		or not path_value.strip()
		or "\0" in path_value
	):
		raise KeyFileValidationError(
			"Key-file path must be a non-empty path string"
		)
	return Path(path_value)


def _create_windows_key_file(directory: Path) -> tuple[int, Path]:
	"""Create a temporary key file with a private DACL from its creation."""
	import ctypes
	import msvcrt
	from ctypes import wintypes

	class SecurityAttributes(ctypes.Structure):
		_fields_ = [
			("length", wintypes.DWORD),
			("security_descriptor", ctypes.c_void_p),
			("inherit_handle", wintypes.BOOL),
		]

	security_descriptor = ctypes.c_void_p()
	sddl = "D:P(A;;FA;;;OW)(A;;FA;;;SY)"
	advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
	kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

	convert = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
	convert.argtypes = [
		wintypes.LPCWSTR,
		wintypes.DWORD,
		ctypes.POINTER(ctypes.c_void_p),
		ctypes.POINTER(wintypes.DWORD),
	]
	convert.restype = wintypes.BOOL
	if not convert(sddl, 1, ctypes.byref(security_descriptor), None):
		raise ctypes.WinError(ctypes.get_last_error())

	try:
		security_attributes = SecurityAttributes(
			ctypes.sizeof(SecurityAttributes),
			security_descriptor,
			False,
		)
		create_file = kernel32.CreateFileW
		create_file.argtypes = [
			wintypes.LPCWSTR,
			wintypes.DWORD,
			wintypes.DWORD,
			ctypes.POINTER(SecurityAttributes),
			wintypes.DWORD,
			wintypes.DWORD,
			wintypes.HANDLE,
		]
		create_file.restype = wintypes.HANDLE
		close_handle = kernel32.CloseHandle
		close_handle.argtypes = [wintypes.HANDLE]
		close_handle.restype = wintypes.BOOL

		generic_read = 0x80000000
		generic_write = 0x40000000
		create_new = 1
		file_attribute_normal = 0x00000080
		file_exists_errors = {80, 183}
		for _ in range(100):
			temporary_path = directory / f".key-{secrets.token_hex(16)}"
			handle = create_file(
				str(temporary_path),
				generic_read | generic_write,
				0,
				ctypes.byref(security_attributes),
				create_new,
				file_attribute_normal,
				None,
			)
			if (
				handle is None
				or handle == ctypes.c_void_p(-1).value
			):
				error_code = ctypes.get_last_error()
				if error_code in file_exists_errors:
					continue
				raise ctypes.WinError(error_code)

			handle_transferred = False
			try:
				fd_flags = os.O_RDWR | os.O_BINARY | os.O_NOINHERIT
				fd = msvcrt.open_osfhandle(handle, fd_flags)
				handle_transferred = True
				return fd, temporary_path
			finally:
				if not handle_transferred:
					if not close_handle(handle):
						_LOGGER.warning(
							"Could not close a new Windows key-file handle: %s",
							ctypes.WinError(ctypes.get_last_error()),
						)
					_remove_temporary_file(temporary_path)

		raise ctypes.WinError(80)
	finally:
		local_free = kernel32.LocalFree
		local_free.argtypes = [ctypes.c_void_p]
		local_free.restype = ctypes.c_void_p
		local_free(security_descriptor)


def _open_windows_key_file_fd(path: Path) -> int:
	import ctypes
	import msvcrt
	from ctypes import wintypes

	class FileTime(ctypes.Structure):
		_fields_ = [
			("low", wintypes.DWORD),
			("high", wintypes.DWORD),
		]

	class ByHandleFileInformation(ctypes.Structure):
		_fields_ = [
			("attributes", wintypes.DWORD),
			("creation_time", FileTime),
			("last_access_time", FileTime),
			("last_write_time", FileTime),
			("volume_serial_number", wintypes.DWORD),
			("file_size_high", wintypes.DWORD),
			("file_size_low", wintypes.DWORD),
			("number_of_links", wintypes.DWORD),
			("file_index_high", wintypes.DWORD),
			("file_index_low", wintypes.DWORD),
		]

	kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
	create_file = kernel32.CreateFileW
	create_file.argtypes = [
		wintypes.LPCWSTR,
		wintypes.DWORD,
		wintypes.DWORD,
		ctypes.c_void_p,
		wintypes.DWORD,
		wintypes.DWORD,
		wintypes.HANDLE,
	]
	create_file.restype = wintypes.HANDLE
	get_file_info = kernel32.GetFileInformationByHandle
	get_file_info.argtypes = [
		wintypes.HANDLE,
		ctypes.POINTER(ByHandleFileInformation),
	]
	get_file_info.restype = wintypes.BOOL
	get_file_type = kernel32.GetFileType
	get_file_type.argtypes = [wintypes.HANDLE]
	get_file_type.restype = wintypes.DWORD
	close_handle = kernel32.CloseHandle
	close_handle.argtypes = [wintypes.HANDLE]
	close_handle.restype = wintypes.BOOL

	generic_read = 0x80000000
	share_read_only = 0x00000001
	open_existing = 3
	open_reparse_point = 0x00200000
	handle = create_file(
		str(path),
		generic_read,
		share_read_only,
		None,
		open_existing,
		open_reparse_point,
		None,
	)
	if handle is None or handle == ctypes.c_void_p(-1).value:
		raise ctypes.WinError(ctypes.get_last_error())

	handle_transferred = False
	try:
		ctypes.set_last_error(0)
		file_type = get_file_type(handle)
		file_type_error = ctypes.get_last_error()
		if file_type == 0 and file_type_error:
			raise ctypes.WinError(file_type_error)
		if file_type != 1:
			raise KeyFileValidationError("Key files must be regular files")

		info = ByHandleFileInformation()
		if not get_file_info(handle, ctypes.byref(info)):
			raise ctypes.WinError(ctypes.get_last_error())
		if info.attributes & 0x00000400:
			raise KeyFileValidationError(
				"Symbolic links and reparse points are not allowed for key files"
			)
		if info.attributes & 0x00000010:
			raise KeyFileValidationError("Key files must be regular files")

		fd_flags = os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT
		# The CRT owns the handle only after returning a valid descriptor.
		fd = msvcrt.open_osfhandle(handle, fd_flags)
		handle_transferred = True
		return fd
	finally:
		if not handle_transferred and not close_handle(handle):
			close_error = ctypes.get_last_error()
			_LOGGER.warning(
				"Could not close Windows key-file handle: %s",
				ctypes.WinError(close_error),
			)


def _open_key_file_fd(path: Path) -> int:
	if platform.system() == "Windows":
		return _open_windows_key_file_fd(path)

	flags = (
		os.O_RDONLY
		| getattr(os, "O_BINARY", 0)
		| getattr(os, "O_NONBLOCK", 0)
		| getattr(os, "O_NOFOLLOW", 0)
	)
	return os.open(path, flags)


def _read_up_to(fd: int, length: int) -> bytes:
	chunks = []
	remaining = length
	while remaining:
		chunk = os.read(fd, remaining)
		if not chunk:
			break
		chunks.append(chunk)
		remaining -= len(chunk)
	return b"".join(chunks)


def _publish_key_file(temporary_path: Path, destination: Path) -> bool:
	if platform.system() == "Windows":
		os.rename(temporary_path, destination)
		return False
	os.link(temporary_path, destination)
	return True


def _remove_temporary_file(temporary_path: Path) -> None:
	try:
		temporary_path.unlink()
	except FileNotFoundError:
		return
	except OSError as error:
		_LOGGER.warning(
			"Could not remove temporary key file %s; manual cleanup may be "
			"required: %s",
			temporary_path,
			error,
		)


@final
class KeyFile:
	"""A key loaded from or generated in one file.

	Use :meth:`generate` or :meth:`load` to create instances. ``close`` drops
	this object's reference to the immutable secret bytes; it cannot guarantee
	secure erasure of memory. Attribute guards prevent accidental mutation but
	are not a security boundary in Python.
	"""

	__slots__ = ("_path", "_secret")

	def __init_subclass__(cls, **kwargs: object) -> None:
		del cls, kwargs
		raise TypeError("KeyFile cannot be subclassed")

	def __init__(
		self,
		path: str | os.PathLike[str],
		secret: bytes,
		*,
		_token: object | None = None,
	) -> None:
		if _token is not _CONSTRUCTION_TOKEN:
			raise TypeError("Use KeyFile.generate() or KeyFile.load()")
		if not isinstance(secret, bytes):
			raise KeyFileValidationError("The key secret must be bytes")
		if len(secret) != _KEY_SIZE:
			raise KeyFileValidationError(
				f"A key must contain exactly {_KEY_SIZE} bytes"
			)
		object.__setattr__(self, "_path", Path(path))
		object.__setattr__(self, "_secret", secret)

	def __setattr__(self, name: str, value: object) -> None:
		del name, value
		raise AttributeError(f"{type(self).__name__} state is read-only")

	def __delattr__(self, name: str) -> None:
		del name
		raise AttributeError(f"{type(self).__name__} state is read-only")

	@classmethod
	def generate(
		cls: type[_KeyFileType], path: str | os.PathLike[str]
	) -> _KeyFileType:
		"""Create and publish a new key file without replacing an existing file.

		An occupied destination raises :class:`KeyFileAlreadyExistsError`.
		POSIX temporary files use ``mkstemp`` permissions. On Windows, the file
		is created with a protected owner-and-LocalSystem DACL in
		``SECURITY_ATTRIBUTES`` and ``CREATE_NEW``, so inherited permissions
		never expose the temporary file. POSIX directory metadata is synced on a
		best-effort basis after publication. A sync failure is logged and does
		not change the successful publication result.
		"""
		destination = _coerce_path(path)
		directory = destination.parent
		try:
			if platform.system() == "Windows":
				fd, temporary_path = _create_windows_key_file(directory)
			else:
				fd, temporary_name = tempfile.mkstemp(
					prefix=".key-", dir=directory
				)
				temporary_path = Path(temporary_name)
		except OSError as error:
			raise KeyFileIOError(
				"Unable to create a temporary key file"
			) from error

		try:
			secret = secrets.token_bytes(_KEY_SIZE)
			remaining = memoryview(secret)
			while remaining:
				written = os.write(fd, remaining)
				if written <= 0:
					raise OSError("Writing the temporary key made no progress")
				remaining = remaining[written:]
			os.fsync(fd)
		except BaseException as error:
			try:
				os.close(fd)
			except OSError as cleanup_error:
				_LOGGER.warning(
					"Could not close temporary key-file descriptor: %s",
					cleanup_error,
				)
			_remove_temporary_file(temporary_path)
			if isinstance(error, OSError):
				raise KeyFileIOError(
					"Unable to write or synchronize the temporary key file"
				) from error
			raise

		try:
			os.close(fd)
		except OSError as error:
			_remove_temporary_file(temporary_path)
			raise KeyFileIOError(
				"Unable to close the temporary key file"
			) from error

		# Publish atomically without replacing an existing destination.
		try:
			temporary_file_remains = _publish_key_file(
				temporary_path, destination
			)
		except FileExistsError as error:
			_remove_temporary_file(temporary_path)
			raise KeyFileAlreadyExistsError(
				f"Key file already exists: {destination}"
			) from error
		except OSError as error:
			_remove_temporary_file(temporary_path)
			raise KeyFileIOError(
				"Unable to write or publish the key file"
			) from error

		try:
			directory_synced = _fsync_directory(directory)
		except OSError as error:
			_LOGGER.warning(
				"Key file %s was published, but syncing its parent directory "
				"failed; crash durability is not guaranteed: %s",
				destination,
				error,
			)
		else:
			if directory_synced is False:
				_LOGGER.warning(
					"Key file %s was published, but its filesystem does not "
					"support parent-directory syncing; crash durability is "
					"not guaranteed.",
					destination,
				)
		finally:
			if temporary_file_remains:
				_remove_temporary_file(temporary_path)

		return cls(destination, secret, _token=_CONSTRUCTION_TOKEN)

	@classmethod
	def load(
		cls: type[_KeyFileType], path: str | os.PathLike[str]
	) -> _KeyFileType:
		"""Load a regular key file; symbolic links and special files are rejected.

		Windows opens the final path component with
		``FILE_FLAG_OPEN_REPARSE_POINT`` and rejects all reparse points, closing
		the check/open race for symbolic links and junctions. The Windows handle
		allows read sharing but disallows concurrent write or delete access.
		POSIX uses
		``O_NOFOLLOW`` when available; without it, a concurrent path replacement
		can race the pre-open link check. POSIX loading does not lock against
		writers, so a concurrent modification can produce bytes that are not a
		consistent snapshot even when exactly 32 bytes are read.
		"""
		key_path = _coerce_path(path)
		try:
			path_info = key_path.lstat()
		except OSError as error:
			raise KeyFileIOError("Unable to inspect the key file") from error
		if stat.S_ISLNK(path_info.st_mode):
			raise KeyFileValidationError(
				"Symbolic links are not allowed for key files"
			)
		if not stat.S_ISREG(path_info.st_mode):
			raise KeyFileValidationError(
				"Key files must be regular files"
			)

		try:
			fd = _open_key_file_fd(key_path)
		except OSError as error:
			raise KeyFileIOError("Unable to open the key file") from error

		try:
			if not stat.S_ISREG(os.fstat(fd).st_mode):
				raise KeyFileValidationError(
					"Key files must be regular files"
				)
			secret = _read_up_to(fd, _KEY_SIZE + 1)
		except BaseException as error:
			try:
				os.close(fd)
			except OSError as cleanup_error:
				_LOGGER.warning(
					"Could not close key-file descriptor after read failure: %s",
					cleanup_error,
				)
			if isinstance(error, OSError):
				raise KeyFileIOError("Unable to read the key file") from error
			raise

		try:
			os.close(fd)
		except OSError as error:
			raise KeyFileIOError("Unable to close the key file") from error

		if len(secret) != _KEY_SIZE:
			raise KeyFileValidationError(
				f"Key file must contain exactly {_KEY_SIZE} bytes"
			)
		return cls(key_path, secret, _token=_CONSTRUCTION_TOKEN)

	@property
	def is_closed(self) -> bool:
		return self._secret is None

	@property
	def path(self) -> Path:
		return self._path

	def _get_secret(self) -> bytes:
		"""Return the secret to trusted internal callers while open."""
		if self._secret is None:
			raise KeyFileStateError("KeyFile is closed")
		return self._secret

	def close(self) -> None:
		"""Drop this object's reference to the secret; memory is not wiped."""
		object.__setattr__(self, "_secret", None)

	def __enter__(self) -> KeyFile:
		self._get_secret()
		return self

	def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None:
		del exc_type, exc_value, traceback
		self.close()

	def __repr__(self) -> str:
		return f"{type(self).__name__}(path={str(self._path)!r}, is_closed={self.is_closed})"
