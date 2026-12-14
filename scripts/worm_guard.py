#!/usr/bin/env python3
"""CI entrypoint for Font Worm Guard static Git-object inspection.

Zero external dependencies (Python 3.11+ standard library only). Locates and
invokes the repository's root ``worm_guard.py`` scanner fail-closed (exit 2 if
the scanner module is missing, unreadable, or escapes repository containment).
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def _load_root_scanner() -> object:
    script_path = Path(__file__).resolve()
    repo_root = script_path.parent.parent.resolve()
    candidate = repo_root / "worm_guard.py"

    if candidate.is_symlink():
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(repo_root):
            raise RuntimeError("Scanner symlink resolves outside repository root.")
        scanner_path = resolved
    else:
        scanner_path = candidate.resolve(strict=True)

    if not scanner_path.is_relative_to(repo_root) or not scanner_path.is_file():
        raise RuntimeError("Root worm_guard.py scanner is missing or invalid.")

    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    spec = importlib.util.spec_from_file_location("_font_worm_guard_root", scanner_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to construct module spec for worm_guard.py.")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not hasattr(module, "main") or not callable(module.main):
        raise RuntimeError("Root worm_guard.py does not expose a callable main().")
    return module


def main(argv: list[str] | None = None) -> int:
    try:
        scanner = _load_root_scanner()
    except Exception as exc:  # fail-closed on any loader/containment error
        print(f"Worm guard CI runner error: {exc}", file=sys.stderr)
        return 2

    args = list(sys.argv[1:] if argv is None else argv)
    try:
        return int(scanner.main(args))
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    except Exception as exc:
        print(f"Worm guard CI runner error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
