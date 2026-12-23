# API reference

The reference below is generated from the Python source docstrings using
mkdocstrings. Private implementation helpers are included where they are part
of the documented internal behavior.

## Configuration

::: config
    options:
      members:
        - Crypto
        - KeyFileConfig
        - Steganography
        - Files
        - files

## Exceptions

::: crypto.exceptions
    options:
      members:
        - CryptoError
        - ValidationError
        - CryptoFileError
        - HeaderError
        - UnsupportedVersionError
        - IntegrityError
        - TruncatedStreamError

::: authentification.exceptions
    options:
      members:
        - AuthenticationError
        - KeyFileValidationError
        - KeyFileStateError
        - KeyFileAlreadyExistsError
        - KeyFileIOError

## Key files

::: authentification.key_file
    options:
      members:
        - KeyFile

`KeyFile.generate(path)` stages a 32-byte cryptographically random key in the
destination directory and syncs its contents before atomically publishing it
without replacing an existing destination. POSIX uses a hard link, so the
filesystem must support hard links; Windows uses a same-directory rename that
fails if the destination already exists. On POSIX, the temporary file has
restrictive `mkstemp` permissions (normally `0600`). On Windows, generation
creates the temporary file with a protected DACL in `SECURITY_ATTRIBUTES`
and `CREATE_NEW`. It grants full file access only to the owner and LocalSystem,
so inherited directory permissions never apply to the temporary key.

`KeyFile.load(path)` accepts only regular files and rejects symbolic links and
special files such as FIFOs. It uses no-follow opening where the platform
supports it. On Windows, it opens the path itself using the native
`FILE_FLAG_OPEN_REPARSE_POINT` flag and rejects reparse points, including
symbolic links and junctions. Validation, lifecycle-state, destination
collision, and filesystem failures raise `KeyFileValidationError`,
`KeyFileStateError`, `KeyFileAlreadyExistsError`, and `KeyFileIOError`
respectively; I/O errors retain their native cause. On Windows, loading uses
read-only sharing so concurrent writers and deletion are blocked while the
file is open. On POSIX systems without
`O_NOFOLLOW`, symlink detection uses a pre-open metadata check and cannot rule
out a concurrent path replacement; strict no-follow protection is therefore
not universal. On Windows, read-only sharing blocks concurrent writers and
deletion while loading. POSIX `load()` does not lock the file against
concurrent writers, so a writer can change the bytes during reading.
The exact 32-byte length
check does not guarantee that the returned bytes represent a consistent
snapshot. Callers must protect the key file from modification during loading
if snapshot consistency is required.

After publication, POSIX systems also sync the parent directory where
supported. Directory-sync errors and temporary-file cleanup failures are
logged as warnings; neither reverses a successful publication nor prevents
`generate()` from returning the created key. If directory syncing fails, the
file is published but its survival across a sudden power loss is not
guaranteed: atomic visibility and crash durability are separate guarantees.
Windows skips directory syncing. `KeyFile.close()` drops its
reference to the immutable secret bytes, but does not guarantee that the bytes
are erased from memory. Invalid key material or access to a closed key raises
the corresponding `authentification.exceptions` error. Attribute guards
discourage accidental mutation but are not a security boundary in Python.

## Key derivation

::: crypto.password_derivator
    options:
      members:
        - PasswordDerivator

::: crypto.key_derivator
    options:
      members:
        - KeyDerivator

::: crypto.encryption_key_derivator
    options:
      members:
        - EncryptionKeyDerivator

## Password preparation

::: crypto.password_utils
    options:
      members:
        - prepare_password

## AES-GCM

::: crypto.aes_cipher
    options:
      members:
        - AESCipher

## In-memory encryption

::: crypto.encryption_orchestrator
    options:
      members:
        - EncryptionOrchestrator

## Stream encryption

::: crypto.stream_crypto
    options:
      members:
        - _read_up_to
        - encrypt_stream
        - decrypt_stream

## File encryption

::: crypto.file_cipher
    options:
      members:
        - _get_path_lock
        - _output_path
        - _decrypted_output_path
        - encrypt_file
        - decrypt_file

## File management exceptions

::: file_management.exceptions
    options:
      members:
        - FileManagementError
        - InvalidOutputNameError
        - InvalidAttemptError
        - AtomicOutputStateError
        - OutputCreationError
        - OutputPublicationError

## Output naming

::: file_management.naming
    options:
      members:
        - build_output_path

## Atomic output

::: file_management.atomic_output
    options:
      members:
        - AtomicOutput
