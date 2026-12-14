"""Scripted tests of the interactive CLI: every menu option is driven through input()/getpass()."""
from __future__ import annotations

import argparse
import builtins
import getpass
from pathlib import Path

import pytest

from scs import cli
from scs.server import start_in_thread

ALICE_PW = "Alice-Secret-2026"
BOB_PW = "Bob-Secret-2026"


@pytest.fixture()
def server(tmp_path: Path):
    srv, _ = start_in_thread(host="127.0.0.1", port=0, data_dir=tmp_path / "server", lockout_seconds=60)
    yield srv
    srv.shutdown()
    srv.server_close()


def _run(monkeypatch, server, data: Path, user: str, inputs: list[str], secrets: list[str]) -> None:
    """Run one client session; ``inputs`` feed input() and ``secrets`` feed getpass()."""
    answers, passwords = iter(inputs), iter(secrets)
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(answers))
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": next(passwords))
    args = argparse.Namespace(host="127.0.0.1", port=server.port, user=user, data=str(data),
                              message_max_age=3600.0)
    cli.run_client(args)


def test_full_menu_walkthrough(monkeypatch, capsys, server, tmp_path: Path) -> None:
    data = tmp_path / "clients"
    report = tmp_path / "report.txt"
    report.write_text("confidential report\n", encoding="utf-8")

    _run(monkeypatch, server, data, "alice", ["1", "0"], [ALICE_PW, ALICE_PW])
    _run(monkeypatch, server, data, "bob",
         ["1", "2", "3", "alice", "Hi Alice, it's Bob", "5", "10", "0"], [BOB_PW, BOB_PW, BOB_PW])
    _run(monkeypatch, server, data, "alice",
         ["2", "4", "6", str(report), "7", str(report), "8", "1", "9", "5", "99", "10", "0"],
         [ALICE_PW, ALICE_PW, ALICE_PW])
    out = capsys.readouterr().out

    assert "registered 'alice'" in out and "registered 'bob'" in out
    assert "encrypted for alice, signed and sent" in out
    assert "Hi Alice, it's Bob" in out and "signature_ok=True integrity_ok=True fresh=True" in out
    assert "[matches]" in out  # from-scratch SHA-256 agrees with the library
    assert "report.txt -> " in out and "keys rotated" in out
    assert "Unknown option." in out and "logged out" in out
    assert (data / "clients" / "alice" / "vault" / "decrypted" / "report.txt").read_text() == "confidential report\n"


def test_errors_are_reported_not_raised(monkeypatch, capsys, server, tmp_path: Path) -> None:
    data = tmp_path / "clients"
    _run(monkeypatch, server, data, "carol", ["1", "1", "3", "0"], ["Carol-2026x", "different1", "weak", "weak"])
    out = capsys.readouterr().out
    assert "passwords do not match" in out
    assert "[FAIL] RegistrationError" in out
    assert "[FAIL] AuthenticationError" in out  # sending before login


def test_invalid_username_and_arguments(monkeypatch, capsys, server, tmp_path: Path) -> None:
    _run(monkeypatch, server, tmp_path, "X!", [], [])
    assert "[FAIL]" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["client", "--user", "alice", "--message-max-age", "-1"])
