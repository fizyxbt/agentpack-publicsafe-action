#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REQUIRED_FILES = (".gitignore", "LICENSE", "SECURITY.md", "README.md")
REQUIRED_GITIGNORE = (
    "node_modules/",
    "dist/",
    "build/",
    "coverage/",
    ".env",
    ".env.*",
    "logs/",
    ".DS_Store",
    ".idea/",
    ".vscode/",
    "*.bak",
    "*.backup",
    "*~",
)
README_SECTIONS = (
    "privacy",
    "security",
    "no telemetry",
    "local-only behavior",
    "what files are generated",
    "safe usage before running in a real repo",
)
FORBIDDEN_NAMES = {
    ".env",
    "node_modules",
    "dist",
    "build",
    "coverage",
    "logs",
    "__pycache__",
}
FORBIDDEN_SUFFIXES = (".log", ".bak", ".backup", ".pyc", "~")
SECRET_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}"),
    re.compile(r"-----BEGIN (RSA|OPENSSH|EC|DSA) PRIVATE KEY-----"),
)
MACHINE_PATHS = (
    re.compile("/" + "Users" + r"/[^/\s]+"),
    re.compile("/" + "home" + r"/[^/\s]+"),
    re.compile(r"[A-Za-z]:\\" + "Users" + r"\\[^\\\s]+"),
)
NETWORK_TERMS = (
    "fet" + "ch(",
    "XML" + "HttpRequest",
    "axios" + ".",
    "requests" + ".",
    "urllib" + ".request",
    "http" + ".client",
    "socket" + ".",
)
NETWORK_CODE = re.compile(r"\b(" + "|".join(re.escape(term) for term in NETWORK_TERMS) + r")")
WARNING_WORDS = ("posthog", "segment", "sentry", "telemetry", "analytics", "tracking")
WARNING_CODE = re.compile(r"\b(" + "|".join(WARNING_WORDS) + r")\b", re.I)


@dataclass(frozen=True)
class Finding:
    path: str
    message: str


def main() -> int:
    args = parse_args()
    root = Path(args.path).expanduser().resolve()
    findings = audit(root, allow_readme_warning_words=parse_bool(args.allow_readme_warning_words))
    if findings:
        print("agentpack-publicsafe-action: failed")
        for finding in findings:
            print(f"- {finding.path}: {finding.message}")
        return 1
    print("agentpack-publicsafe-action: passed")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check public repository hygiene.")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--allow-readme-warning-words", default="true")
    return parser.parse_args()


def parse_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def audit(root: Path, allow_readme_warning_words: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    if not root.exists():
        return [Finding(str(root), "path does not exist")]

    findings.extend(required_file_findings(root))
    findings.extend(gitignore_findings(root))
    findings.extend(readme_findings(root))
    findings.extend(artifact_findings(root))
    findings.extend(content_findings(root, allow_readme_warning_words))
    return findings


def required_file_findings(root: Path) -> list[Finding]:
    return [Finding(name, "required file is missing") for name in REQUIRED_FILES if not (root / name).is_file()]


def gitignore_findings(root: Path) -> list[Finding]:
    path = root / ".gitignore"
    if not path.is_file():
        return []
    entries = {line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip() and not line.strip().startswith("#")}
    return [Finding(".gitignore", f"missing entry: {entry}") for entry in REQUIRED_GITIGNORE if entry not in entries]


def readme_findings(root: Path) -> list[Finding]:
    path = root / "README.md"
    if not path.is_file():
        return []
    headings = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            headings.add(stripped.lstrip("#").strip().lower())
    return [Finding("README.md", f"missing section: {section}") for section in README_SECTIONS if section not in headings]


def artifact_findings(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for current, dirnames, filenames in os.walk(root):
        current_path = Path(current)
        if ".git" in current_path.parts:
            dirnames[:] = []
            continue
        for dirname in list(dirnames):
            if dirname in FORBIDDEN_NAMES or dirname.startswith(".env."):
                findings.append(Finding(display(root, current_path / dirname), "forbidden generated or private artifact"))
        for filename in filenames:
            if filename in FORBIDDEN_NAMES or filename.startswith(".env.") or filename.endswith(FORBIDDEN_SUFFIXES):
                findings.append(Finding(display(root, current_path / filename), "forbidden generated or private artifact"))
    return sorted(findings, key=lambda item: item.path)


def content_findings(root: Path, allow_readme_warning_words: bool) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_text_files(root):
        relative = display(root, path)
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                findings.append(Finding(relative, "secret-shaped value found"))
        for pattern in MACHINE_PATHS:
            if pattern.search(text):
                findings.append(Finding(relative, "machine-specific path found"))
        if NETWORK_CODE.search(text):
            findings.append(Finding(relative, "external network call implementation found"))
        if WARNING_CODE.search(text) and not (allow_readme_warning_words and relative in {"README.md", "tests/test_publicsafe_action.py", "scripts/publicsafe_action.py"}):
            findings.append(Finding(relative, "telemetry or analytics implementation wording found"))
    return findings


def iter_text_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for current, dirnames, filenames in os.walk(root):
        current_path = Path(current)
        if ".git" in current_path.parts:
            dirnames[:] = []
            continue
        dirnames[:] = [dirname for dirname in dirnames if dirname not in FORBIDDEN_NAMES]
        for filename in filenames:
            path = current_path / filename
            if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip"}:
                continue
            files.append(path)
    return files


def display(root: Path, target: Path) -> str:
    try:
        return target.relative_to(root).as_posix()
    except ValueError:
        return target.as_posix()


if __name__ == "__main__":
    raise SystemExit(main())
