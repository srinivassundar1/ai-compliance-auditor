"""File scanner — walks a repository and yields files for analysis."""

from __future__ import annotations

import os
from pathlib import Path

# Extensions to scan
SCANNABLE_EXTENSIONS = {
    ".py", ".js", ".ts", ".java", ".go", ".rb", ".rs",
    ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf",
    ".env", ".sh", ".bash", ".dockerfile", ".tf", ".hcl",
    ".xml", ".properties", ".sql",
}

# Directories to skip
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache",
    "vendor", "target",
}

MAX_FILE_SIZE = 512 * 1024  # 512 KB


def scan_files(repo_path: str) -> list[tuple[str, str]]:
    """Walk the repo and return list of (relative_path, content) tuples."""
    root = Path(repo_path).resolve()
    results: list[tuple[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune skipped directories in-place
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for filename in filenames:
            filepath = Path(dirpath) / filename
            if filepath.suffix.lower() not in SCANNABLE_EXTENSIONS:
                continue
            if filepath.stat().st_size > MAX_FILE_SIZE:
                continue

            rel_path = str(filepath.relative_to(root))
            try:
                content = filepath.read_text(encoding="utf-8", errors="ignore")
                results.append((rel_path, content))
            except (OSError, UnicodeDecodeError):
                continue

    return results
