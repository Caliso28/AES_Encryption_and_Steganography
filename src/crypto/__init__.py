"""Authenticated encryption utilities for bytes, streams, and files.

The :mod:`crypto` package exposes its implementation through focused modules:
:mod:`crypto.aes_cipher`, :mod:`crypto.encryption_orchestrator`,
:mod:`crypto.stream_crypto`, and :mod:`crypto.file_cipher`.
"""

from .encryption_orchestrator import EncryptionOrchestrator

from .stream_crypto import encrypt_stream, decrypt_stream

from .file_cipher import encrypt_file, decrypt_file

__all__ = [
    "EncryptionOrchestrator",
    "encrypt_stream",
    "decrypt_stream",
    "encrypt_file",
    "decrypt_file",
]
