"""Tests for scs.auth: registration rules, scrypt storage, lockout, sessions."""
import json
from pathlib import Path

import pytest

from scs.auth import INVALID_CREDENTIALS, SessionManager, UserStore
from scs.exceptions import AccountLockedError, AuthenticationError, RegistrationError

PW = "Password123"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def pem(rsa_pair) -> str:
    return rsa_pair[1].to_pem().decode()


@pytest.fixture
def store(tmp_path: Path, clock: FakeClock, pem: str) -> UserStore:
    s = UserStore(tmp_path / "users.json", clock=clock)
    s.register("alice", PW, pem)
    return s


def test_register_and_verify(store: UserStore, pem: str) -> None:
    store.verify("alice", PW)
    assert store.exists("alice") and store.list_users() == ["alice"]
    assert store.get_public_key("alice") == pem
    assert store.get_public_key("nobody") is None


def test_password_not_stored_in_clear(store: UserStore) -> None:
    raw = store.path.read_text()
    assert PW not in raw
    record = json.loads(raw)["alice"]
    assert len(bytes.fromhex(record["salt"])) == 16
    assert len(bytes.fromhex(record["hash"])) == 32
    assert record["scrypt"] == {"n": 16384, "r": 8, "p": 1, "dklen": 32}


def test_duplicate_rejected(store: UserStore, pem: str) -> None:
    with pytest.raises(RegistrationError, match="taken"):
        store.register("alice", PW, pem)


@pytest.mark.parametrize("password", ["short1", "allletters", "12345678", ""])
def test_weak_password_rejected(store: UserStore, pem: str, password: str) -> None:
    with pytest.raises(RegistrationError):
        store.register("bob", password, pem)


@pytest.mark.parametrize("username", ["ab", "Alice", "bob!", "a" * 21, "eve|x"])
def test_bad_username_rejected(store: UserStore, pem: str, username: str) -> None:
    with pytest.raises(RegistrationError):
        store.register(username, PW, pem)


def test_bad_public_key_rejected(store: UserStore) -> None:
    with pytest.raises(RegistrationError):
        store.register("bob", PW, "not a key")


def test_same_password_different_hashes(store: UserStore, pem: str) -> None:
    store.register("bob", PW, pem)
    users = json.loads(store.path.read_text())
    assert users["alice"]["salt"] != users["bob"]["salt"]
    assert users["alice"]["hash"] != users["bob"]["hash"]


def test_wrong_password(store: UserStore) -> None:
    with pytest.raises(AuthenticationError) as exc:
        store.verify("alice", "Wrong12345")
    assert not isinstance(exc.value, AccountLockedError)


def test_unknown_user_same_error_as_wrong_password(store: UserStore) -> None:
    with pytest.raises(AuthenticationError) as wrong_pw:
        store.verify("alice", "Wrong12345")
    with pytest.raises(AuthenticationError) as unknown:
        store.verify("mallory", "Wrong12345")
    assert str(wrong_pw.value) == str(unknown.value) == INVALID_CREDENTIALS
    assert type(wrong_pw.value) is type(unknown.value)


def test_lockout_after_5_failures_and_unlock(store: UserStore, clock: FakeClock) -> None:
    for _ in range(4):
        with pytest.raises(AuthenticationError):
            store.verify("alice", "Wrong12345")
    with pytest.raises(AccountLockedError):
        store.verify("alice", "Wrong12345")  # 5th failure locks
    with pytest.raises(AccountLockedError):
        store.verify("alice", PW)  # even the right password is refused while locked
    clock.now += 61
    store.verify("alice", PW)  # lock expired
    with pytest.raises(AuthenticationError) as exc:
        store.verify("alice", "Wrong12345")
    assert not isinstance(exc.value, AccountLockedError)  # counter was reset


def test_failure_after_lock_expiry_starts_new_window(store: UserStore, clock: FakeClock) -> None:
    for _ in range(5):
        with pytest.raises(AuthenticationError):
            store.verify("alice", "Wrong12345")
    clock.now += 61
    with pytest.raises(AuthenticationError) as exc:
        store.verify("alice", "Wrong12345")
    assert not isinstance(exc.value, AccountLockedError)


def test_success_resets_counter(store: UserStore) -> None:
    for _ in range(4):
        with pytest.raises(AuthenticationError):
            store.verify("alice", "Wrong12345")
    store.verify("alice", PW)
    for _ in range(4):
        with pytest.raises(AuthenticationError) as exc:
            store.verify("alice", "Wrong12345")
        assert not isinstance(exc.value, AccountLockedError)


@pytest.mark.parametrize("password", [None, 12345678, b"Password123"])
def test_non_string_credentials_rejected_cleanly(store: UserStore, pem: str, password) -> None:
    # values arrive from network JSON: wrong types must not crash the server
    with pytest.raises(AuthenticationError, match=INVALID_CREDENTIALS):
        store.verify("alice", password)
    with pytest.raises(AuthenticationError, match=INVALID_CREDENTIALS):
        store.verify(None, password)  # type: ignore[arg-type]
    with pytest.raises(RegistrationError):
        store.register("bob", password, pem)


def test_set_public_key(store: UserStore, rsa_pair2) -> None:
    new_pem = rsa_pair2[1].to_pem().decode()
    store.set_public_key("alice", new_pem)
    assert store.get_public_key("alice") == new_pem
    with pytest.raises(AuthenticationError):
        store.set_public_key("ghost", new_pem)
    with pytest.raises(ValueError):
        store.set_public_key("alice", "garbage")


def test_session_token_valid_and_expires(clock: FakeClock) -> None:
    sm = SessionManager(ttl=1800, clock=clock)
    token = sm.create("alice")
    assert len(token) >= 40
    assert sm.validate(token) == "alice"
    clock.now += 1799
    assert sm.validate(token) == "alice"
    clock.now += 2
    with pytest.raises(AuthenticationError):
        sm.validate(token)


def test_session_tokens_unique_and_revocable(clock: FakeClock) -> None:
    sm = SessionManager(clock=clock)
    t1, t2 = sm.create("alice"), sm.create("alice")
    assert t1 != t2
    sm.revoke(t1)
    with pytest.raises(AuthenticationError):
        sm.validate(t1)
    assert sm.validate(t2) == "alice"


@pytest.mark.parametrize("token", [None, "", "forged-token", 42])
def test_invalid_tokens(clock: FakeClock, token) -> None:
    with pytest.raises(AuthenticationError):
        SessionManager(clock=clock).validate(token)
