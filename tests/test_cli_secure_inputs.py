"""Credential input stays out of argv on stdin and is never echoed."""

from __future__ import annotations

import importlib
import io
import os
import sys
import tomllib
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = os.environ.get("AIOPS_TEST_PACKAGE") or tomllib.loads(
    (ROOT / "pyproject.toml").read_text()
)["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"][0]
SENTINEL = "private-fixture-value-71a9"
MASTER = "fixture-master-password"


@pytest.fixture
def secrets(tmp_path, monkeypatch):
    store = importlib.import_module(f"{PACKAGE}.secretstore")
    command = importlib.import_module(f"{PACKAGE}.cli.secret")
    app = importlib.import_module(f"{PACKAGE}.cli").app
    monkeypatch.setenv(store.MASTER_PASSWORD_ENV, MASTER)
    monkeypatch.setattr(store, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(store, "SECRETS_FILE", tmp_path / "secrets.enc")
    monkeypatch.setattr(store, "LEGACY_ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(command, "SECRETS_FILE", tmp_path / "secrets.enc")
    monkeypatch.setattr(store, "_cached", None)
    return app, store, command, tmp_path


@pytest.mark.parametrize("ending", ["", "\n", "\r\n"])
def test_stdin_encrypts_value_without_echo_and_removes_one_line_ending(secrets, ending):
    app, store, _, home = secrets
    value = "  " + SENTINEL + "-é\t"
    result = CliRunner().invoke(app, ["secret", "set", "prod", "--stdin"], input=value + ending)
    assert result.exit_code == 0, result.output
    assert store.SecretStore.unlock(MASTER).get("prod") == value
    assert SENTINEL not in result.output
    assert SENTINEL not in (home / "secrets.enc").read_text()


def test_default_hidden_prompt_is_retained(secrets, monkeypatch):
    app, store, command, _ = secrets
    prompts = []
    monkeypatch.setattr(
        command.getpass, "getpass", lambda prompt: prompts.append(prompt) or SENTINEL
    )
    result = CliRunner().invoke(app, ["secret", "set", "prod"])
    assert result.exit_code == 0, result.output
    assert len(prompts) == 1
    assert store.SecretStore.unlock(MASTER).get("prod") == SENTINEL
    assert SENTINEL not in result.output


def test_legacy_value_still_works_and_warns_only_on_stderr(secrets):
    app, store, _, _ = secrets
    result = CliRunner().invoke(app, ["secret", "set", "prod", "--value", SENTINEL])
    assert result.exit_code == 0, result.output
    assert store.SecretStore.unlock(MASTER).get("prod") == SENTINEL
    assert "--stdin" in result.stderr
    assert "--value" not in result.stdout
    assert SENTINEL not in result.output


@pytest.mark.parametrize("args, value, reason", [
    (["--stdin", "--value", SENTINEL], SENTINEL, "cannot be combined"),
    (["--stdin"], "", "must not be empty"),
    (["--stdin"], "\n", "must not be empty"),
    (["--stdin"], SENTINEL + "x" * 65536, "too large"),
])
def test_invalid_stdin_does_not_unlock_or_write(secrets, monkeypatch, args, value, reason):
    app, _, command, home = secrets

    def unexpected(*args, **kwargs):
        raise AssertionError("invalid input must fail before master-password resolution")

    monkeypatch.setattr(command, "resolve_master_password", unexpected)
    result = CliRunner().invoke(app, ["secret", "set", "prod", *args], input=value)
    assert result.exit_code != 0
    assert reason in result.output
    assert SENTINEL not in result.output
    assert not (home / "secrets.enc").exists()


def test_multiline_secret_preserves_embedded_newline(secrets):
    app, store, _, _ = secrets
    value = SENTINEL + "\nsecond-line"
    result = CliRunner().invoke(app, ["secret", "set", "prod", "--stdin"], input=value + "\n")
    assert result.exit_code == 0, result.output
    assert store.SecretStore.unlock(MASTER).get("prod") == value
    assert SENTINEL not in result.output


def test_stdin_reader_rejects_tty_before_reading(monkeypatch):
    helper = importlib.import_module(f"{PACKAGE}.cli._input")

    class Terminal:
        def isatty(self):
            return True

        def read(self, limit):
            raise AssertionError("must not block for terminal input")

    monkeypatch.setattr(sys, "stdin", Terminal())
    with pytest.raises(typer.BadParameter, match="redirected"):
        helper.read_stdin_text()


def test_stdin_reader_hides_io_error_details(monkeypatch):
    helper = importlib.import_module(f"{PACKAGE}.cli._input")

    class Broken(io.StringIO):
        def read(self, limit):
            raise OSError(SENTINEL)

    monkeypatch.setattr(sys, "stdin", Broken())
    with pytest.raises(typer.BadParameter) as caught:
        helper.read_stdin_text()
    assert SENTINEL not in str(caught.value)


def test_stdin_reader_bounds_reads_and_keeps_text_exact(monkeypatch):
    helper = importlib.import_module(f"{PACKAGE}.cli._input")
    monkeypatch.setattr(sys, "stdin", io.StringIO("é\n\n"))
    assert helper.read_stdin_text(limit=3) == "é\n\n"
    monkeypatch.setattr(sys, "stdin", io.StringIO("x" * 4))
    with pytest.raises(typer.BadParameter, match="too large"):
        helper.read_stdin_text(limit=3)
