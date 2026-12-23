"""Authenticated encryption utilities for bytes, streams, and files.

The :mod:`crypto` package exposes its implementation through focused modules:
:mod:`crypto.aes_cipher`, :mod:`crypto.encryption_orchestrator`,
:mod:`crypto.stream_crypto`, and :mod:`crypto.file_cipher`.
"""

from .encryption_orchestrator import EncryptionOrchestrator
from .file_cipher import decrypt_file, encrypt_file
from .stream_crypto import decrypt_stream, encrypt_stream

__all__ = [
    "EncryptionOrchestrator",
    "decrypt_file",
    "decrypt_stream",
    "encrypt_file",
    "encrypt_stream",
]
