#!/usr/bin/env python3
"""Read-only audit for static-site migration outputs."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from pathlib import Path


DANGEROUS_EXTENSIONS = {
    ".php",
    ".php3",
    ".php4",
    ".php5",
    ".php7",
    ".php8",
    ".phtml",
    ".phar",
    ".cgi",
    ".pl",
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".exe",
    ".bat",
    ".cmd",
    ".ps1",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".sql",
    ".log",
}

SENSITIVE_NAMES = {
    ".env",
    ".env.example",
    "artisan",
    "composer.json",
    "composer.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "vite.config.js",
    "phpunit.xml",
}

SUSPICIOUS_PATTERNS = [
    rb"<\?php",
    rb"<\?=",
    rb"eval\s*\(",
    rb"base64_decode\s*\(",
    rb"openssl_decrypt\s*\(",
    rb"gzinflate\s*\(",
    rb"gzuncompress\s*\(",
    rb"str_rot13\s*\(",
    rb"assert\s*\(",
    rb"shell_exec\s*\(",
    rb"passthru\s*\(",
    rb"proc_open\s*\(",
    rb"popen\s*\(",
    rb"curl_exec\s*\(",
    rb"file_put_contents\s*\(",
    rb"fwrite\s*\(",
    rb"include\s+\$_",
    rb"require\s+\$_",
    rb"\$_COOKIE",
    rb"\$_POST",
    rb"\$_REQUEST",
]

NON_PHP_ASSET_EXTENSIONS = {
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".ico",
    ".svg",
    ".css",
    ".js",
    ".txt",
    ".json",
    ".webp",
}

SIGNATURES = {
    ".png": [bytes.fromhex("89504E470D0A1A0A")],
    ".jpg": [bytes.fromhex("FFD8FF")],
    ".jpeg": [bytes.fromhex("FFD8FF")],
    ".gif": [b"GIF87a", b"GIF89a"],
    ".webp": [b"RIFF"],
    ".ico": [bytes.fromhex("00000100")],
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def rel(path: Path, root: Path) -> str:
    return str(path.relative_to(root)).replace(os.sep, "/")


def first_match(data: bytes) -> str | None:
    for pattern in SUSPICIOUS_PATTERNS:
        if re.search(pattern, data, flags=re.IGNORECASE):
            return pattern.decode("ascii", errors="replace")
    return None


def has_valid_signature(path: Path, data: bytes) -> bool | None:
    signatures = SIGNATURES.get(path.suffix.lower())
    if not signatures:
        return None
    return any(data.startswith(sig) for sig in signatures)


def audit(root: Path) -> int:
    root = root.resolve()
    findings: list[str] = []
    files = [p for p in root.rglob("*") if p.is_file()]

    print(f"Static site audit: {root}")
    print(f"Files scanned: {len(files)}")
    print()

    for path in sorted(files):
        name = path.name.lower()
        ext = path.suffix.lower()
        data = path.read_bytes()
        path_rel = rel(path, root)
        digest = sha256(path)

        print(f"{path_rel}\t{path.stat().st_size} bytes\tSHA256 {digest}")

        if ext in DANGEROUS_EXTENSIONS or name in SENSITIVE_NAMES:
            findings.append(f"PROHIBITED FILE: {path_rel}")

        match = first_match(data)
        if match:
            findings.append(f"SUSPICIOUS PATTERN {match!r}: {path_rel}")

        if ext in NON_PHP_ASSET_EXTENSIONS and re.search(rb"<\?(php|=)", data, re.IGNORECASE):
            findings.append(f"PHP IN NON-PHP ASSET: {path_rel}")

        signature_ok = has_valid_signature(path, data[:16])
        if signature_ok is False:
            findings.append(f"UNEXPECTED FILE SIGNATURE: {path_rel}")

    print()
    if findings:
        print("Findings:")
        for item in findings:
            print(f"- {item}")
        return 2

    print("No prohibited files or suspicious patterns found.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit a static-site output directory without executing code.")
    parser.add_argument("path", type=Path, help="Static-site output directory")
    args = parser.parse_args()

    if not args.path.exists() or not args.path.is_dir():
        print(f"Not a directory: {args.path}", file=sys.stderr)
        return 1

    return audit(args.path)


if __name__ == "__main__":
    raise SystemExit(main())
