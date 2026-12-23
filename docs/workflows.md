# Encryption workflows

## In-memory payloads

Use `EncryptionOrchestrator` when the full plaintext is already a `bytes`
object. Its result is a dictionary of Base64 strings that can be serialized by
an application, with a format version, AES-GCM identifier, Argon2id parameters,
and password encoding/normalization identifiers. It generates a random salt
and nonce and derives an AES key with the recorded Argon2id parameters.

```python
from crypto.aes_cipher import AESCipher
from crypto.encryption_key_derivator import EncryptionKeyDerivator
from crypto.encryption_orchestrator import EncryptionOrchestrator
from crypto.password_derivator import PasswordDerivator

key_derivator = EncryptionKeyDerivator(PasswordDerivator())
crypto = EncryptionOrchestrator(key_derivator, AESCipher())
record = crypto.encrypt("passphrase", b"small payload")
plaintext = crypto.decrypt("passphrase", record)
```

Keep the configuration of injected derivators unchanged for the lifetime of
the orchestrator. Its KDF parameters are validated during initialization and
used for key derivation and recorded metadata.

This representation is not the on-disk stream format: use the streaming APIs
for large inputs and files.

New in-memory records normalize passwords to Unicode NFC before UTF-8 encoding.
The metadata is authenticated as AES-GCM associated data. Decryption accepts
the versioned mapping format only.

`PasswordDerivator()` uses the production security profile by default. If a
test needs faster derivation, pass `profile=KDFProfile.TEST` explicitly; do
not use that profile for production data. Decryption normally enforces the
production minimums; to decrypt test files made with weaker parameters, use
the test profile explicitly. For stream tests, set `Crypto.KDF_PROFILE` to
`KDFProfile.TEST` as well.

Production derivations are capped at 256 MiB and 5 Argon2id iterations.
Derivations are serialized within each process, and a call that cannot get a
slot within one second fails with `KDFBusyError`. The iteration cap limits
computational work, but it is not a hard wall-clock timeout because the native
Argon2id operation cannot safely be interrupted in-process.

## Streaming data

`encrypt_stream` and `decrypt_stream` accept readable binary streams and return
iterators of byte chunks. The caller owns and closes the streams. Always
consume the full decryption iterator: authentication and truncation checks are
performed record by record, and an incomplete final stream is only detected
when the iterator reaches its end.

```python
import io

from crypto.stream_crypto import decrypt_stream, encrypt_stream

encrypted = b"".join(encrypt_stream(io.BytesIO(b"payload"), "passphrase"))
plaintext = b"".join(decrypt_stream(io.BytesIO(encrypted), "passphrase"))
```

For large streams, write each yielded chunk to a destination rather than
joining all chunks in memory.
These direct stream functions do not resolve key-file paths or load a
configured key file; pass an open `KeyFile` explicitly when one is required.

## Files

`encrypt_file` and `decrypt_file` are wrappers around the streaming API. They:

- accept a source path and an optional existing destination **directory**;
- use `files.dest_path` from `config.py` when no destination argument is
  provided, falling back to the source directory when that setting is `None`;
- choose a numbered output filename rather than overwrite an existing file,
  using parentheses before the extension (for example,
  `document_encrypted(1).pdf`);
- stage results in a temporary file in the destination directory;
- synchronize the completed temporary file before publication;
- publish with atomic no-replace semantics, so concurrent processes use
  different numbered names rather than overwrite one another.

On POSIX, publication uses a hard link within the destination filesystem,
which must support hard links. On Windows, it uses a same-directory rename
that fails if the destination already exists. Both approaches avoid replacing
an existing output. Synchronizing the file contents does not guarantee that
the directory entry survives a sudden power loss.

`AtomicOutput` is a single-use context manager: write to its stream and call
`commit` at most once while the context is open. Exiting without committing
discards the temporary file. A synchronization or publication failure raises
an error and leaves the destination unpublished; context exit still attempts
to remove the temporary file. If removal fails, it is logged but does not
replace the original error, and the temporary path is retained on the
`AtomicOutput` instance for manual cleanup. After a successful commit, the
published file is not rolled back if later code fails; a cleanup failure may
leave both the published file and temporary file in place.

Set the project-wide default by changing the existing mutable settings object
in `config.py`, for example `files.dest_path = Path("output")`. An explicit
`dest_path` argument overrides that setting for one call. Any selected
destination must identify an existing directory.

If decryption fails, no partially decrypted destination is published. File
names use `_encrypted` and `_decrypted` suffixes.

## Key files

All three encryption APIs can combine a password with an open
`KeyFile`:

```python
import io

from authentification import KeyFile
from crypto.stream_crypto import decrypt_stream, encrypt_stream

key_file = KeyFile.generate("secret.key")
encrypted = b"".join(
    encrypt_stream(
        io.BytesIO(b"payload"),
        "passphrase",
        key_file=key_file,
    )
)
plaintext = b"".join(
    decrypt_stream(
        io.BytesIO(encrypted),
        "passphrase",
        key_file=key_file,
    )
)
key_file.close()
```

For file operations, provide a `Crypto` instance with its own enabled
`KEY_FILE_CONFIG`:

```python
from config import Crypto, KeyFileConfig

key_config = Crypto(
    KEY_FILE_CONFIG=KeyFileConfig(enabled=True, path="secret.key")
)
encrypted_path = encrypt_file("report.pdf", "passphrase", config=key_config)
decrypted_path = decrypt_file(
    encrypted_path, "passphrase", config=key_config
)
```

Pass the instance as the `config` constructor argument to
`EncryptionOrchestrator` to use the same default there. An explicit `KeyFile`
takes precedence. Passing `key_file=None` explicitly disables the configured
default for that operation. When a key file is omitted, the orchestrator
metadata or file header decides whether decryption must load the configured
key file. Direct `encrypt_stream` and `decrypt_stream` calls do not load
configured files; they require an explicit open `KeyFile` when needed.
Key-file objects loaded by the library are closed automatically after the
operation; explicitly supplied objects remain caller-owned.

`KeyFile.generate()` creates a 32-byte random secret atomically without
replacement. `KeyFile.load()` accepts only a regular file and rejects symbolic
links and special files. On Windows, the public key-file API opens the final
component with reparse-point checks and read-only sharing, and generation
creates the temporary file with a protected DACL in `SECURITY_ATTRIBUTES`,
limited to the owner and LocalSystem. On POSIX,
`O_NOFOLLOW` is used where supported. Neither API guarantees physical memory
erasure or prevents a process with sufficient privileges from changing the
file: `close()` only releases the object's Python reference.

## Data flow

```mermaid
flowchart LR
    Password --> Argon2id
    Salt --> Argon2id
    Argon2id --> AESKey["AES-256 key"]
    Plaintext --> Chunker
    NonceBase["Random nonce base"] --> NonceCounter["Nonce base + record counter"]
    Chunker --> AESGCM
    AESKey --> AESGCM
    NonceCounter --> AESGCM
    RecordMetadata["Counter, final-record flag, plaintext length"] --> AESGCM
    AESGCM --> AuthenticatedRecords["Ciphertext + authentication tag"]
    Header["Versioned header: salt, KDF parameters, chunk size, nonce base"] --> Output
    AuthenticatedRecords --> Output
```

## Error handling

Catch the package's `CryptoError` base class when an application wants to handle
expected crypto failures uniformly. More specific subclasses distinguish
invalid input (`ValidationError`), malformed headers (`HeaderError`), failed
authentication (`IntegrityError`), unsupported format versions
(`UnsupportedVersionError`), incomplete streams (`TruncatedStreamError`), and
resource contention (`KDFBusyError`). File and stream I/O failures use
`CryptoFileError`.
