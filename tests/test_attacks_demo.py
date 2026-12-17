"""Runs scripts/attacks_demo.py inside the test suite: every attack must be blocked."""
import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "attacks_demo.py"


def _load():
    spec = importlib.util.spec_from_file_location("attacks_demo", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses need the module to be registered
    spec.loader.exec_module(module)
    return module


def test_every_attack_is_blocked() -> None:
    outcomes = _load().run_all()
    assert len(outcomes) == 13
    failed = [o.attack for o in outcomes if not o.blocked]
    assert failed == [], f"attacks not blocked: {failed}"


def test_main_returns_zero(capsys) -> None:
    assert _load().main() == 0
    assert "13/13 attacks blocked" in capsys.readouterr().out
