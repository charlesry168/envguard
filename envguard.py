#!/usr/bin/env python3
"""envguard — scan git history for accidentally committed secrets in .env files."""

import re
import sys
import subprocess
import argparse
from pathlib import Path
from typing import NamedTuple


# Patterns that look like real secrets (value side)
SECRET_PATTERNS = [
    (re.compile(r'(?i)(password|passwd|secret|token|api[_\s]?key|private[_\s]?key|access[_\s]?key|auth[_\s]?key)\s*=\s*(?!["\']{2})(?!<[^>]+>)(?!\$\{)[^\s\n]{8,}'), "credential"),
    (re.compile(r'sk-[a-zA-Z0-9]{20,}'), "openai_key"),
    (re.compile(r'ghp_[a-zA-Z0-9]{30,}'), "github_token"),
    (re.compile(r'ntn_[a-zA-Z0-9]{30,}'), "notion_key"),
    (re.compile(r'AKIA[0-9A-Z]{16}'), "aws_access_key"),
    (re.compile(r'(?i)-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'), "private_key"),
    (re.compile(r'eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}'), "jwt"),
    (re.compile(r'(?i)(stripe|twilio|sendgrid|mailgun|slack|discord)[_\s]?(secret|key|token)\s*=\s*[^\s\n]{10,}'), "saas_key"),
]

PLACEHOLDER_VALUES = {
    "changeme", "your_key", "your_token", "your_secret", "xxxx", "placeholder",
    "replace_me", "todo", "fixme", "insert_here", "your_password", "example",
    "<your", "${", "%(", "env(", "vault:", "op://",
}

ENV_FILE_PATTERNS = [
    "**/.env",
    "**/.env.*",
    "**/config/.env",
]

IGNORED_EXTENSIONS = {".example", ".sample", ".template", ".dist"}


class Finding(NamedTuple):
    file: str
    line_no: int
    line: str
    pattern_name: str
    commit: str
    commit_date: str


def is_placeholder(value: str) -> bool:
    val_lower = value.lower().strip('"\'')
    for ph in PLACEHOLDER_VALUES:
        if ph in val_lower:
            return True
    return False


def scan_content(content: str, filename: str, commit: str, commit_date: str) -> list[Finding]:
    findings = []
    for i, line in enumerate(content.splitlines(), 1):
        line_stripped = line.strip()
        if line_stripped.startswith("#"):
            continue
        for pattern, name in SECRET_PATTERNS:
            m = pattern.search(line)
            if m and not is_placeholder(m.group(0)):
                findings.append(Finding(
                    file=filename,
                    line_no=i,
                    line=line.strip()[:100],
                    pattern_name=name,
                    commit=commit,
                    commit_date=commit_date,
                ))
                break
    return findings


def get_git_log_env_files() -> list[tuple[str, str, str]]:
    """Return list of (commit_hash, date, filepath) for commits touching env-like files."""
    result = subprocess.run(
        ["git", "log", "--all", "--name-only", "--format=%H %ai", "--diff-filter=A"],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        return []

    entries = []
    current_commit = ""
    current_date = ""
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(" ", 2)
        if len(parts) >= 2 and len(parts[0]) == 40:
            current_commit = parts[0]
            current_date = parts[1] if len(parts) > 1 else ""
        elif current_commit and ("env" in line.lower() or line.endswith(".env")):
            suffix = Path(line).suffix
            if suffix not in IGNORED_EXTENSIONS:
                entries.append((current_commit, current_date, line))

    return entries


def get_file_at_commit(commit: str, filepath: str) -> str | None:
    result = subprocess.run(
        ["git", "show", f"{commit}:{filepath}"],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        return None
    return result.stdout


def scan_working_dir(path: Path) -> list[Finding]:
    findings = []
    for pattern in ENV_FILE_PATTERNS:
        for env_file in path.glob(pattern):
            if env_file.suffix in IGNORED_EXTENSIONS:
                continue
            content = env_file.read_text(errors="ignore")
            for finding in scan_content(content, str(env_file.relative_to(path)), "WORKING_DIR", "now"):
                findings.append(finding)
    return findings


def scan_git_history() -> list[Finding]:
    entries = get_git_log_env_files()
    findings = []
    seen = set()
    for commit, date, filepath in entries:
        content = get_file_at_commit(commit, filepath)
        if not content:
            continue
        for f in scan_content(content, filepath, commit[:8], date[:10]):
            key = (f.file, f.line_no, f.pattern_name, f.commit)
            if key not in seen:
                seen.add(key)
                findings.append(f)
    return findings


def print_findings(findings: list[Finding], verbose: bool = False):
    if not findings:
        print("✅ No secrets detected.")
        return

    print(f"\n🚨 Found {len(findings)} potential secret(s):\n")
    for f in findings:
        location = f"[{f.commit}] {f.file}:{f.line_no}"
        print(f"  ⚠️  {f.pattern_name.upper()} — {location}")
        if verbose:
            print(f"     {f.date if hasattr(f, 'date') else f.commit_date}")
            print(f"     {f.line}")
        print()

    print("Remediation steps:")
    print("  1. Rotate any exposed credentials immediately")
    print("  2. Remove from git history: git filter-repo --path <file> --invert-paths")
    print("  3. Add .env to .gitignore")
    print("  4. Use a secrets manager or environment variables in CI/CD")


def main():
    parser = argparse.ArgumentParser(
        prog="envguard",
        description="Scan git history and working directory for accidentally committed secrets",
    )
    parser.add_argument("--history", action="store_true", help="Scan git commit history (slower)")
    parser.add_argument("--dir", action="store_true", help="Scan working directory (default)")
    parser.add_argument("--all", action="store_true", help="Scan both history and working dir")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--path", default=".", help="Path to scan (default: current directory)")
    args = parser.parse_args()

    scan_dir = not args.history or args.dir or args.all
    scan_hist = args.history or args.all

    if not scan_dir and not scan_hist:
        scan_dir = True

    all_findings = []

    if scan_dir:
        print(f"Scanning working directory: {args.path}")
        findings = scan_working_dir(Path(args.path))
        all_findings.extend(findings)

    if scan_hist:
        print("Scanning git history for env files...")
        findings = scan_git_history()
        all_findings.extend(findings)

    print_findings(all_findings, verbose=args.verbose)

    if all_findings:
        sys.exit(1)


if __name__ == "__main__":
    main()
