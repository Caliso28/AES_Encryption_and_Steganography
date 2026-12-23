"""Opt-in orchestrator benchmarks.

Run with ``pytest -o addopts= -m benchmark tests/benchmarks``.
"""

import secrets

import pytest

from config import KDFProfile
from crypto.aes_cipher import AESCipher
from crypto.encryption_key_derivator import EncryptionKeyDerivator
from crypto.encryption_orchestrator import EncryptionOrchestrator
from crypto.password_derivator import PasswordDerivator

PASSWORD = "benchmark passphrase"


@pytest.fixture
def orchestrator():
    return EncryptionOrchestrator(
        EncryptionKeyDerivator(
            PasswordDerivator(
                memory_cost=8 * 1024,
                time_cost=1,
                parallelism=1,
                profile=KDFProfile.TEST,
            )
        ),
        AESCipher(),
    )


@pytest.mark.benchmark
@pytest.mark.parametrize("size", [1024, 1024 * 1024])
def test_full_encryption_performance(orchestrator, benchmark, size):
    data = secrets.token_bytes(size)

    encrypted = benchmark.pedantic(
        orchestrator.encrypt,
        args=(PASSWORD, data),
        iterations=1,
        rounds=3,
    )

    assert orchestrator.decrypt(PASSWORD, encrypted) == data


@pytest.mark.benchmark
@pytest.mark.parametrize("size", [1024, 1024 * 1024])
def test_full_decryption_performance(orchestrator, benchmark, size):
    data = secrets.token_bytes(size)
    encrypted = orchestrator.encrypt(PASSWORD, data)

    decrypted = benchmark.pedantic(
        orchestrator.decrypt,
        args=(PASSWORD, encrypted),
        iterations=1,
        rounds=3,
    )

    assert decrypted == data
