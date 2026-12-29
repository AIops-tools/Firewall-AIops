"""Bounded standard-input transport for sensitive CLI values."""

from __future__ import annotations

import sys

import typer


def read_stdin_text(*, limit: int = 1048576) -> str:
    """Read redirected text, preserving whitespace, with a character limit."""
    try:
        if sys.stdin.isatty():
            raise typer.BadParameter("--stdin requires redirected standard input.")
        text = sys.stdin.read(limit + 1)
    except (OSError, UnicodeError, ValueError):
        raise typer.BadParameter("Could not read standard input.") from None
    if len(text) > limit:
        raise typer.BadParameter("Standard input is too large.")
    return text


def secret_input(value: str | None, *, from_stdin: bool) -> str | None:
    """Resolve stdin/legacy input before unlocking; None retains hidden input."""
    if from_stdin:
        if value is not None:
            raise typer.BadParameter("--stdin cannot be combined with --value.")
        text = read_stdin_text(limit=65536)
        if text.endswith("\r\n"):
            text = text[:-2]
        elif text.endswith("\n"):
            text = text[:-1]
        if not text:
            raise typer.BadParameter("Secret value must not be empty.")
        return text
    if value is not None:
        typer.echo(
            "Warning: --value may expose the secret in shell history or process listings. "
            "Use --stdin or omit --value for a hidden prompt.",
            err=True,
        )
    return value
