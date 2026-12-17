"""Shared in-process CLI invocation helper for audit trail unit and integration tests."""

from __future__ import annotations

import contextlib
import io
import os
import sys
from unittest import mock


def invoke_cli(fn, argv, *, stdin_text=None, env_overrides=None):
    """Run a CLI ``main(argv)`` callable in-process and return ``(rc, stdout, stderr)``."""
    out, err, saved_stdin = io.StringIO(), io.StringIO(), sys.stdin
    try:
        if stdin_text is not None:
            sys.stdin = io.StringIO(stdin_text)
        ctx = mock.patch.dict(os.environ, env_overrides, clear=False) if env_overrides else contextlib.nullcontext()
        with ctx, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = fn(argv)
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 2
    finally:
        sys.stdin = saved_stdin
    return rc, out.getvalue(), err.getvalue()
