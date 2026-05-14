from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

BLOCKED_RUNTIME_DIRS = {"var", "reports", "state"}
IGNORED_DIRS = {".venv", "__pycache__", ".pytest_cache", "dist", "build", ".ruff_cache", ".mypy_cache"}
BLOCKED_EXTENSIONS = {".pem", ".key", ".log"}
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"),
    re.compile(r"ocid1\.[A-Za-z0-9._-]{24,}"),
]
ALLOWLIST = {
    "scripts/publish_guard.py",
    "README.md",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail if local tenancy data or secrets are publishable.")
    parser.add_argument("--root", default=str(Path.cwd()))
    args = parser.parse_args(argv)
    failures = check_publishable_tree(Path(args.root).resolve())
    if failures:
        print("Publish guard failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1
    print("Publish guard passed: no runtime data or obvious secrets found.")
    return 0


def check_publishable_tree(root: Path) -> list[str]:
    failures: list[str] = []
    for path in root.rglob("*"):
        rel = path.relative_to(root).as_posix()
        if ".git/" in rel or path.is_dir():
            continue
        parts = set(path.relative_to(root).parts)
        if parts & IGNORED_DIRS:
            continue
        if parts & BLOCKED_RUNTIME_DIRS:
            failures.append(f"blocked runtime path present: {rel}")
            continue
        if path.suffix in BLOCKED_EXTENSIONS or rel.startswith("config.local."):
            failures.append(f"blocked local file present: {rel}")
            continue
        if rel in ALLOWLIST:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                failures.append(f"sensitive pattern in publishable file: {rel}")
                break
    return failures

