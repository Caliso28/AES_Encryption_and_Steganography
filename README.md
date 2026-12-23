# AES Encryption and Steganography

Password-based authenticated encryption for byte strings, binary streams, and
files, implemented with Argon2id and AES-GCM.

> [!NOTE]
> Despite the repository name, this project does not currently implement
> steganography. It provides encryption only.

## Features

- Derives encryption keys from passwords with Argon2id.
- Encrypts and authenticates data with AES-GCM.
- Provides separate APIs for in-memory bytes, chunked streams, and files.
- Authenticates stream records and detects tampering and truncation.
- Supports an optional 32-byte key file in every encryption API.
- Stages file output and publishes it only after the operation succeeds,
  without overwriting existing files.

## Installation

Clone the repository, then install the package and development dependencies
into your active Python environment:

```console
python scripts/manage_project.py install
```

This installs the project in editable mode, along with its test and
documentation tools. To install only the runtime package:

```console
python -m pip install .
```

The core runtime dependency is `cryptography` (version 44 or newer).

## Quick start

### Encrypt and decrypt a file

```python
from crypto.file_cipher import decrypt_file, encrypt_file

encrypted_path = encrypt_file("report.pdf", "a strong passphrase")
decrypted_path = decrypt_file(encrypted_path, "a strong passphrase")

print(f"Encrypted file: {encrypted_path}")
print(f"Decrypted file: {decrypted_path}")
```

Files are written beside the source by default. The optional `dest_path`
argument is an existing **directory**, not an output filename. Existing files
are preserved; a numbered name is chosen if the expected output name already
exists. Numbering uses parentheses before the extension, for example
`document_encrypted(1).pdf`.

To configure a default output directory for both file encryption and
decryption, change the `files` setting in `src/config.py`. Its default is
`Files()`, whose `dest_path` is `None`, so files are written beside their
source. Set its `dest_path` field to an existing directory:

```python
from pathlib import Path

from config import files

files.dest_path = Path.home() / "Encrypted"
```

To choose a default output filename stem for both operations, set
`files.output_name` to a name without an extension:

```python
files.output_name = "archive"
```

For example, encrypting `document.pdf` produces `archive.pdf`. An explicit
`name_output` argument passed to `encrypt_file` or `decrypt_file` takes priority
over `files.output_name`. If neither is set, the automatic `_encrypted` and
`_decrypted` suffixes are preserved.

The `Files` settings are mutable, so this changes the existing `files` object;
you do not need to create a replacement. `Path` is imported here to build the
destination path.

The configured directory must already exist. An explicit `dest_path` passed to
`encrypt_file` or `decrypt_file` takes precedence for that call.

### Encrypt an in-memory payload

```python
from crypto.aes_cipher import AESCipher
from crypto.encryption_key_derivator import EncryptionKeyDerivator
from crypto.encryption_orchestrator import EncryptionOrchestrator
from crypto.password_derivator import PasswordDerivator

key_derivator = EncryptionKeyDerivator(PasswordDerivator())
crypto = EncryptionOrchestrator(key_derivator, AESCipher())
encrypted = crypto.encrypt("a strong passphrase", b"small payload")
plaintext = crypto.decrypt("a strong passphrase", encrypted)
```

For in-memory format version 1 and binary stream/file format `CRP1`, string
passwords are normalized to Unicode NFC and then encoded as UTF-8 before
Argon2id. Thus canonically equivalent Unicode spellings produce the same key.
The encrypted in-memory result records its normalization rule alongside the
AES-GCM and Argon2id metadata and Base64-encoded `salt`, `nonce`, and
`ciphertext` values.

Stream and file APIs also accept `bytes` passwords as raw bytes; these are not
Unicode-normalized.

### Process a binary stream

```python
import io

from crypto.stream_crypto import decrypt_stream, encrypt_stream

encrypted = b"".join(
    encrypt_stream(io.BytesIO(b"payload"), "a strong passphrase")
)
plaintext = b"".join(
    decrypt_stream(io.BytesIO(encrypted), "a strong passphrase")
)
```

For large inputs, write each yielded chunk to a destination instead of joining
the chunks in memory. The caller owns the input streams. Consume the entire
decryption iterator so that final authentication and truncation checks run.
These direct stream functions do not resolve key-file paths or load a
configured key file; pass an open `KeyFile` explicitly when one is required.

### Use a key file

```python
from authentification import KeyFile
from crypto.file_cipher import decrypt_file, encrypt_file

key_file = KeyFile.generate("secret.key")

encrypted = encrypt_file("report.pdf", "a strong passphrase", key_file=key_file)
decrypted = decrypt_file(encrypted, "a strong passphrase", key_file=key_file)

key_file.close()
```

`KeyFile.generate()` creates exactly 32 cryptographically random bytes and
publishes the file without replacing an existing destination.
`KeyFile.load()` opens an existing key file as an immutable in-memory secret.
An open object can be reused explicitly across operations, but callers remain
responsible for closing it.

To configure a default key file for file operations, pass a `Crypto` instance
with its own `KEY_FILE_CONFIG`:

```python
from config import Crypto, KeyFileConfig

key_config = Crypto(
    KEY_FILE_CONFIG=KeyFileConfig(enabled=True, path="secret.key")
)
encrypted = encrypt_file("report.pdf", "a strong passphrase", config=key_config)
decrypted = decrypt_file(encrypted, "a strong passphrase", config=key_config)
```

For `EncryptionOrchestrator`, pass that instance as the `config` constructor
argument. The orchestrator and file APIs load the configured key file when the
`key_file` argument is omitted. Pass `key_file=None` to explicitly disable the
configured key file for an operation. Decryption reads the authenticated
metadata or stream header and loads the configured key file only when the
encrypted data requires one.

## Security notes

- Use a strong, unique passphrase and keep it secret.
- Generated key files contain one 32-byte secret. On POSIX, temporary files use
  restrictive permissions. On Windows, the protected owner-and-LocalSystem
  DACL is supplied in `SECURITY_ATTRIBUTES` when the temporary file is created,
  so the file never receives inherited directory permissions.
  Close key-file objects after use; `close()` drops their Python reference but
  cannot guarantee physical memory erasure.
- Each encryption uses a fresh cryptographically secure 128-bit salt and
  96-bit nonce. The in-memory orchestrator keeps no persistent key or nonce
  history; uniqueness relies on this random generation.
- The stream and file format authenticates each record. Do not treat a
  decryption as successful until the full stream has been consumed.
- This library does not provide steganography or a command-line encryption
  interface. Its key-file support stores and combines a single 32-byte secret;
  it does not provide password vaults or hardware-backed key management.

## Development

Run the correctness tests from the repository root:

```console
pytest tests
```

Performance benchmarks are opt-in:

```console
pytest -o addopts= -m benchmark tests/benchmarks
```

Build or preview the documentation locally:

```console
playwright install chromium
mkdocs build --strict
mkdocs serve
```

The build produces per-page PDF download buttons and a combined
`site/documentation.pdf`. A MkDocs post-build hook creates
`site/offline-docs.zip` automatically for both `mkdocs build` and `mkdocs
serve`; it contains the generated HTML, CSS, JavaScript, and PDF files.

## Documentation website

The documentation is published to
[GitHub Pages](https://caliso28.github.io/AES_Encryption_and_Steganography/)
after the test suite passes on Python 3.10, 3.11, 3.12, 3.13, and 3.14 for
changes pushed to `main`. To enable it in the repository, open **Settings →
Pages** and set the build and deployment source to **GitHub Actions**. The
workflow builds the MkDocs site, packages the offline ZIP, and deploys both to
Pages.

The project documentation covers [encryption workflows](docs/workflows.md),
the [encrypted stream format](docs/format.md), [benchmarks](docs/benchmarks.md),
and the [API reference](docs/api.md).

## License

This project is distributed under the MIT License. See [LICENCE](LICENCE).
