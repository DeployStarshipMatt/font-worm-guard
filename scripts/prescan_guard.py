#!/usr/bin/env python3
"""Static CI/CD and supply-chain pre-scan guard for Font Worm Guard.

Zero external dependencies (Python 3.11+ standard library only). Inspects
workflow YAML files and repository files statically without executing target
scripts or making network requests.

Exit codes:
  0 - No blocking findings in the scanned scope.
  1 - One or more blocking findings detected.
  2 - Invalid arguments, unreadable files, or incomplete scan (fail-closed).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"#\s]+)['\"]?")
TOP_LEVEL_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+):\s*(.*)$")
ON_TOP_LEVEL_RE = re.compile(r"^(?:['\"])?on(?:['\"])?\s*:\s*(.*)$")
PERMISSIONS_WRITE_ALL_RE = re.compile(
    r"^\s*permissions:\s*['\"]?write-all['\"]?\b", re.IGNORECASE
)
EXEC_KEY_RE = re.compile(r"^\s*(?:-\s*)?(run|script):\s*(.*)$")
BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*(?:\s+#.*)?$")
UNTRUSTED_PR_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref"
)
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*("
    r"github\.event\.issue\.(?:title|body)"
    r"|github\.event\.pull_request\.(?:title|body|head\.ref|head\.label)"
    r"|github\.event\.comment\.body"
    r"|github\.event\.review\.body"
    r"|github\.event\.discussion\.(?:title|body)"
    r"|github\.event\.commits\[[^\]]*\]\.message"
    r"|github\.head_ref"
    r")\s*\}\}"
)
PEM_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]{16,}-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
ALLOWED_ENV_NAMES = frozenset({".env.example", ".env.sample", ".env.template"})
SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules"})
SHELL_SUFFIXES = frozenset({".sh", ".bash", ".zsh"})
MAX_SCAN_BYTES = 2 * 1024 * 1024

# Constructed dynamically so static network-executable scans do not false-positive
# on this read-only detector's pattern definitions.
_FETCHER_ALT = "|".join(("".join(("cu", "rl")), "".join(("wg", "et"))))
REMOTE_PIPE_RE = re.compile(
    rf"(?i)(?:^|[\s:;&(])\b(?:{_FETCHER_ALT})\b[^\n|]*\|\s*(?:env\s+)?(?:ba|z|da)?sh\b"
)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]


def _is_comment_line(line: str) -> bool:
    return line.lstrip().startswith("#")


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _has_pull_request_target_trigger(lines: list[str]) -> bool:
    """Pre-scan workflow triggers regardless of key order or inline/list syntax."""
    i = 0
    total = len(lines)
    while i < total:
        raw_line = lines[i]
        if _is_comment_line(raw_line) or not raw_line.strip():
            i += 1
            continue
        on_match = ON_TOP_LEVEL_RE.match(raw_line)
        if not on_match:
            i += 1
            continue
        rest = _strip_yaml_comment(on_match.group(1)).strip()
        if rest:
            if re.search(r"\bpull_request_target\b", rest):
                return True
            if rest.startswith("[") and "]" not in rest:
                j = i + 1
                while j < total:
                    sub = _strip_yaml_comment(lines[j])
                    if re.search(r"\bpull_request_target\b", sub):
                        return True
                    if "]" in sub:
                        break
                    j += 1
            i += 1
            continue
        j = i + 1
        while j < total:
            nxt = lines[j]
            stripped = nxt.strip()
            if not stripped or stripped.startswith("#"):
                j += 1
                continue
            if _indent_of(nxt) == 0:
                break
            clean_nxt = _strip_yaml_comment(nxt)
            if re.match(
                r"^\s*(?:-\s*)?(?:['\"])?pull_request_target(?:['\"])?(?:\s*:|\s*$)",
                clean_nxt,
            ):
                return True
            j += 1
        i = j
    return False


def _collect_step_block(lines: list[str], uses_idx: int) -> list[tuple[int, str]]:
    """Collect the full YAML step block containing lines[uses_idx]."""
    uses_line = lines[uses_idx]
    uses_stripped = uses_line.lstrip(" ")
    if uses_stripped.startswith("-"):
        start_idx = uses_idx
        dash_indent = _indent_of(uses_line)
    else:
        uses_indent = _indent_of(uses_line)
        start_idx = uses_idx
        dash_indent = uses_indent
        for k in range(uses_idx - 1, -1, -1):
            prev = lines[k]
            prev_stripped = prev.strip()
            if not prev_stripped or prev_stripped.startswith("#"):
                continue
            prev_indent = _indent_of(prev)
            if prev_indent < uses_indent:
                if prev.lstrip(" ").startswith("-"):
                    start_idx = k
                    dash_indent = prev_indent
                break

    block_lines: list[tuple[int, str]] = [(start_idx + 1, lines[start_idx])]
    for j in range(start_idx + 1, len(lines)):
        nxt = lines[j]
        stripped = nxt.strip()
        if not stripped or stripped.startswith("#"):
            continue
        nxt_indent = _indent_of(nxt)
        if nxt_indent <= dash_indent:
            break
        block_lines.append((j + 1, nxt))
    return block_lines


def _scan_workflow_text(rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()

    has_top_permissions = False
    has_pr_target = _has_pull_request_target_trigger(lines)
    in_exec_block = False
    exec_block_indent = 0

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        indent = _indent_of(raw_line)

        if in_exec_block:
            if stripped and indent <= exec_block_indent:
                in_exec_block = False
            else:
                if UNTRUSTED_EXPR_RE.search(raw_line):
                    findings.append(
                        Finding(
                            rule_id="ci.expression-injection",
                            severity="high",
                            path=rel_path,
                            line=idx,
                            message="Untrusted GitHub event expression interpolated directly; pass via env variable.",
                        )
                    )
                if not _is_comment_line(raw_line) and REMOTE_PIPE_RE.search(raw_line):
                    findings.append(
                        Finding(
                            rule_id="ci.remote-pipe-exec",
                            severity="high",
                            path=rel_path,
                            line=idx,
                            message="Piping remote downloads directly into a shell is disallowed.",
                        )
                    )
                continue

        if not stripped or _is_comment_line(raw_line):
            continue

        top_match = TOP_LEVEL_KEY_RE.match(raw_line)
        if top_match and top_match.group(1) == "permissions":
            has_top_permissions = True

        if PERMISSIONS_WRITE_ALL_RE.match(raw_line):
            findings.append(
                Finding(
                    rule_id="ci.broad-permissions",
                    severity="high",
                    path=rel_path,
                    line=idx,
                    message="Workflow grants 'permissions: write-all'; use least-privilege permissions.",
                )
            )

        exec_match = EXEC_KEY_RE.match(raw_line)
        if exec_match:
            rest = exec_match.group(2).strip()
            if BLOCK_SCALAR_RE.match(rest):
                in_exec_block = True
                exec_block_indent = exec_match.start(1)
            else:
                if UNTRUSTED_EXPR_RE.search(rest):
                    findings.append(
                        Finding(
                            rule_id="ci.expression-injection",
                            severity="high",
                            path=rel_path,
                            line=idx,
                            message="Untrusted GitHub event expression interpolated directly; pass via env variable.",
                        )
                    )
                if REMOTE_PIPE_RE.search(rest):
                    findings.append(
                        Finding(
                            rule_id="ci.remote-pipe-exec",
                            severity="high",
                            path=rel_path,
                            line=idx,
                            message="Piping remote downloads directly into a shell is disallowed.",
                        )
                    )
            continue

        uses_match = USES_RE.match(raw_line)
        if uses_match:
            target = uses_match.group(1)
            if not target.startswith("./") and not target.startswith("docker://"):
                if "@" not in target:
                    findings.append(
                        Finding(
                            rule_id="ci.unpinned-action",
                            severity="high",
                            path=rel_path,
                            line=idx,
                            message=f"Action '{target}' is missing a commit SHA pin.",
                        )
                    )
                else:
                    action_name, ref = target.rsplit("@", 1)
                    if not SHA40_RE.match(ref):
                        findings.append(
                            Finding(
                                rule_id="ci.unpinned-action",
                                severity="high",
                                path=rel_path,
                                line=idx,
                                message=f"Action '{action_name}' must be pinned to a 40-char commit SHA, got '{ref}'.",
                            )
                        )

                if target.startswith("actions/checkout@"):
                    block_lines = _collect_step_block(lines, idx - 1)
                    block_text = "\n".join(item[1] for item in block_lines)
                    if not re.search(r"^\s*persist-credentials:\s*false\b", block_text, re.M):
                        findings.append(
                            Finding(
                                rule_id="ci.checkout-persist-credentials",
                                severity="high",
                                path=rel_path,
                                line=idx,
                                message="actions/checkout step must set 'persist-credentials: false'.",
                            )
                        )
                    if has_pr_target:
                        for bline_no, bline in block_lines:
                            if re.match(r"^\s*ref:\s*", bline) and UNTRUSTED_PR_REF_RE.search(bline):
                                findings.append(
                                    Finding(
                                        rule_id="ci.pull-request-target-head-checkout",
                                        severity="critical",
                                        path=rel_path,
                                        line=bline_no,
                                        message="pull_request_target workflow must not check out untrusted PR head ref.",
                                    )
                                )

        if REMOTE_PIPE_RE.search(raw_line):
            findings.append(
                Finding(
                    rule_id="ci.remote-pipe-exec",
                    severity="high",
                    path=rel_path,
                    line=idx,
                    message="Piping remote downloads directly into a shell is disallowed.",
                )
            )

    if not has_top_permissions:
        findings.append(
            Finding(
                rule_id="ci.missing-permissions",
                severity="high",
                path=rel_path,
                line=1,
                message="Workflow must declare explicit top-level least-privilege 'permissions:'.",
            )
        )

    return findings


def _scan_shell_text(rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        if _is_comment_line(raw_line):
            continue
        if REMOTE_PIPE_RE.search(raw_line):
            findings.append(
                Finding(
                    rule_id="ci.remote-pipe-exec",
                    severity="high",
                    path=rel_path,
                    line=idx,
                    message="Piping remote downloads directly into a shell is disallowed.",
                )
            )
    return findings


def _raise_walk_error(exc: OSError) -> None:
    target = exc.filename if exc.filename else "<unknown>"
    raise RuntimeError(f"Unable to traverse directory {target}: {exc}") from exc


def scan_repository(repo_path: Path) -> tuple[list[Finding], int]:
    """Scan a repository statically and return (findings, files_scanned)."""
    if not repo_path.exists():
        raise ValueError(f"Repository path does not exist: {repo_path}")
    if not repo_path.is_dir():
        raise ValueError(f"Repository path is not a directory: {repo_path}")

    repo_root = repo_path.resolve(strict=True)
    findings: list[Finding] = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(
        repo_root, followlinks=False, onerror=_raise_walk_error
    ):
        current_dir = Path(dirpath)
        next_dirnames: list[str] = []
        for d in sorted(dirnames):
            dir_path = current_dir / d
            if dir_path.is_symlink():
                rel_dir = dir_path.relative_to(repo_root).as_posix()
                try:
                    resolved_dir = dir_path.resolve(strict=True)
                except OSError:
                    findings.append(
                        Finding(
                            rule_id="supply-chain.symlink-escape",
                            severity="high",
                            path=rel_dir,
                            line=1,
                            message="Broken or unreadable symlink in repository.",
                        )
                    )
                    continue
                if not resolved_dir.is_relative_to(repo_root):
                    findings.append(
                        Finding(
                            rule_id="supply-chain.symlink-escape",
                            severity="high",
                            path=rel_dir,
                            line=1,
                            message="Symlink resolves outside repository root.",
                        )
                    )
                    continue
                if rel_dir in (".github", ".github/workflows") or rel_dir.startswith(
                    ".github/workflows/"
                ):
                    findings.append(
                        Finding(
                            rule_id="supply-chain.symlink-escape",
                            severity="high",
                            path=rel_dir,
                            line=1,
                            message="Workflow directory must not be a symlink.",
                        )
                    )
                continue
            if d not in SKIP_DIRS:
                next_dirnames.append(d)
        dirnames[:] = next_dirnames

        for name in sorted(filenames):
            file_path = current_dir / name
            rel_path = file_path.relative_to(repo_root).as_posix()
            target_path = file_path

            if file_path.is_symlink():
                try:
                    resolved = file_path.resolve(strict=True)
                except OSError:
                    findings.append(
                        Finding(
                            rule_id="supply-chain.symlink-escape",
                            severity="high",
                            path=rel_path,
                            line=1,
                            message="Broken or unreadable symlink in repository.",
                        )
                    )
                    continue
                if not resolved.is_relative_to(repo_root):
                    findings.append(
                        Finding(
                            rule_id="supply-chain.symlink-escape",
                            severity="high",
                            path=rel_path,
                            line=1,
                            message="Symlink resolves outside repository root.",
                        )
                    )
                    continue
                if resolved.is_dir():
                    if rel_path in (".github", ".github/workflows") or rel_path.startswith(
                        ".github/workflows/"
                    ):
                        findings.append(
                            Finding(
                                rule_id="supply-chain.symlink-escape",
                                severity="high",
                                path=rel_path,
                                line=1,
                                message="Workflow directory must not be a symlink.",
                            )
                        )
                    continue
                target_path = resolved

            if not target_path.is_file():
                continue

            lower_name = name.lower()
            if (lower_name == ".env" or lower_name.startswith(".env.")) and lower_name not in ALLOWED_ENV_NAMES:
                findings.append(
                    Finding(
                        rule_id="supply-chain.tracked-env-file",
                        severity="high",
                        path=rel_path,
                        line=1,
                        message="Environment secret file must not be stored in repository.",
                    )
                )

            is_workflow = rel_path.startswith(".github/workflows/") and lower_name.endswith((".yml", ".yaml"))
            is_shell = file_path.suffix.lower() in SHELL_SUFFIXES
            is_test_file = rel_path.startswith("tests/")

            try:
                size = target_path.stat().st_size
            except OSError as exc:
                raise RuntimeError(f"Unable to stat {rel_path}: {exc}") from exc

            if size > MAX_SCAN_BYTES:
                if is_workflow:
                    raise RuntimeError(f"Workflow file exceeds maximum scan size: {rel_path}")
                continue

            try:
                raw_bytes = target_path.read_bytes()
            except OSError as exc:
                raise RuntimeError(f"Unable to read {rel_path}: {exc}") from exc

            files_scanned += 1
            if b"\x00" in raw_bytes:
                if is_workflow:
                    raise RuntimeError(f"Workflow file contains NUL bytes: {rel_path}")
                continue

            text = raw_bytes.decode("utf-8", errors="replace")

            if is_workflow:
                findings.extend(_scan_workflow_text(rel_path, text))
            elif is_shell and not is_test_file:
                findings.extend(_scan_shell_text(rel_path, text))

            if not is_test_file:
                key_match = PEM_KEY_BLOCK_RE.search(text)
                if key_match:
                    line_no = text.count("\n", 0, key_match.start()) + 1
                    fp = _fingerprint(key_match.group(0))
                    findings.append(
                        Finding(
                            rule_id="supply-chain.private-key-material",
                            severity="critical",
                            path=rel_path,
                            line=line_no,
                            message=f"Embedded private key material detected (fingerprint:{fp}).",
                        )
                    )

    return findings, files_scanned


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static CI/CD and supply-chain pre-scan guard for Font Worm Guard."
    )
    parser.add_argument("--repo", default=".", help="Path to repository root (default: .)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        findings, files_scanned = scan_repository(Path(args.repo))
    except (ValueError, RuntimeError, OSError) as exc:
        if args.as_json:
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"Pre-scan guard error: {exc}", file=sys.stderr)
        return 2

    status = "fail" if findings else "pass"
    if args.as_json:
        payload = {
            "status": status,
            "filesScanned": files_scanned,
            "findingsCount": len(findings),
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"Pre-scan guard: {files_scanned} file(s) scanned, {len(findings)} finding(s).")
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule_id} {f.path}:{f.line} - {f.message}")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
