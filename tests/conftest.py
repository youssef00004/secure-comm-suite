"""Shared fixtures. RSA key generation is slow, so a few key pairs are generated once per session."""
from __future__ import annotations

import pytest

from scs import public_key as pk


@pytest.fixture(scope="session")
def rsa_pair() -> tuple[pk.RSAPrivateKey, pk.RSAPublicKey]:
    return pk.generate_keypair()


@pytest.fixture(scope="session")
def rsa_pair2() -> tuple[pk.RSAPrivateKey, pk.RSAPublicKey]:
    return pk.generate_keypair()


@pytest.fixture(autouse=True)
def test_server_passphrase(monkeypatch):
    from secrets import token_urlsafe
    monkeypatch.setenv("SCS_SERVER_PASSPHRASE", token_urlsafe(32))
