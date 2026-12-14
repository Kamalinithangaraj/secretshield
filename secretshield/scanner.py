"""Shared SecretShield detection engine.

Security invariant: Finding objects contain metadata and masked values only;
raw matched values are never returned, persisted, or logged by this module.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
import hashlib
import hmac
import os
import re
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.exceptions import UnsupportedAlgorithm

def _fingerprint(value: str) -> str | None:
    """Create a keyed fingerprint without storing the original secret."""
    key = os.getenv("SECRET_SHIELD_FINGERPRINT_KEY")

    if not key:
        return None

    return hmac.new(
        key.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

SENSITIVE_FILENAMES = {
    ".env", ".env.local", ".env.production", ".env.development",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "server.key",
}
IGNORED_PARTS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}
MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB
PRIVATE_KEY_MARKERS = (
    "-----BEGIN " + "PRIVATE KEY" + "-----",
    "-----BEGIN " + "RSA PRIVATE KEY" + "-----",
    "-----BEGIN " + "EC PRIVATE KEY" + "-----",
    "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----",
    "-----BEGIN " + "DSA PRIVATE KEY" + "-----",
    "-----BEGIN " + "ENCRYPTED PRIVATE KEY" + "-----",
)

# Rules are intentionally readable and conservative. Gitleaks will be added as
# a second detection layer; these rules provide deterministic local coverage.
_END = r'''(?=["']?\s*(?:[,;)}\]#]|$))'''

RULES: list[tuple[str, re.Pattern[str], str]] = [

    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "high"),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "high"),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{10,}\b"), "high"),
    ("stripe_secret_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"), "high"),
    ("database_url", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s:/]+:[^\s@]+@[^\s]+"), "high"),
    ("generic_password_assignment", re.compile(r'''(?i)(?<![A-Za-z0-9])(password|passwd|pwd)["']?\s*[:=]\s*["']?([^\s"'#,;)}\]]{8,})["']?''' + _END), "high"),
    ("generic_api_key_assignment", re.compile(r'''(?i)(?<![A-Za-z0-9])(api[_-]?key|access[_-]?token|secret[_-]?key)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-/.+=]{12,})["']?''' + _END), "medium"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "medium"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "high"),
]
CONFIDENCE_BY_RULE = {
    "aws_access_key": "high",
    "github_token": "high",
    "gitlab_token": "high",
    "slack_token": "high",
    "stripe_secret_key": "high",
    "database_url": "high",
    "generic_password_assignment": "high",
    "generic_api_key_assignment": "medium",
    "google_api_key": "high",
    "jwt": "high",
}
SAMPLE_CONTEXT_PARTS = {
    "test", "tests", "docs", "doc",
    "examples", "example", "fixtures", "samples",
}


def _confidence_for_context(
    rule_name: str,
    file_name: str,
    line: str,
) -> str:
    """Adjust confidence only when both path and line indicate sample context."""
    base_confidence = CONFIDENCE_BY_RULE.get(rule_name, "medium")

    path_parts = {
        part.lower()
        for part in Path(file_name).parts
    }

    has_sample_path = bool(path_parts & SAMPLE_CONTEXT_PARTS)
    has_sample_marker = bool(
        re.search(
            r"\b(example|sample|dummy|fake|fixture|placeholder)\b",
            line,
            re.IGNORECASE,
        )
    )

    if (
        has_sample_path
        and has_sample_marker
        and rule_name == "generic_password_assignment"
    ):
        return "medium"

    return base_confidence

@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    secret_type: str
    risk: str
    masked_value: str
    message: str
    confidence: str = "medium"
    fingerprint: str | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "secret_type": self.secret_type,
            "risk": self.risk,
            "confidence": self.confidence,
            "masked_value": self.masked_value,
            "message": self.message,
        }

def _mask(value: str) -> str:
    """Mask short secrets completely and reveal minimal hints for longer ones."""
    value = value.strip()

    if len(value) <= 12:
        return "*" * len(value)

    return f"{value[:2]}{'*' * min(12, len(value) - 4)}{value[-2:]}"


def _finding(
    file_name: str,
    line: int,
    kind: str,
    risk: str,
    value: str,
    message: str,
    confidence: str = "medium",
) -> Finding:
    fingerprint = (
        _fingerprint(value)
        if value != "[content hidden]"
        else None
    )

    return Finding(
        file=file_name,
        line=line,
        secret_type=kind,
        risk=risk,
        masked_value=_mask(value) if value != "[content hidden]" else value,
        message=message,
        confidence=confidence,
        fingerprint=fingerprint,
    )


def _is_obvious_placeholder(value: str, rule_name: str) -> bool:
    """Avoid flagging clearly documented template credentials as live secrets."""
    if rule_name == "database_url":
        try:
            parsed = urlsplit(value)
            username = (parsed.username or "").lower()
            db_pass = (parsed.password or "").lower()
        except ValueError:
            return False

        placeholders = {
            "user", "username", "password", "your_password",
            "changeme", "change_me", "replace_me",
            "placeholder", "example",
        }
        return (
            username in placeholders
            or db_pass in placeholders
            or username.startswith("your_")
            or db_pass.startswith("your_")
        )

    normalized = value.strip().strip("\"'").lower()

    placeholders = {
        "changeme", "change_me", "replace_me",
        "placeholder", "example", "your_password",
        "your_api_key", "your_token",
    }

    return (
        normalized in placeholders
        or normalized.startswith("your_")
        or normalized.startswith("replace_me")
        or normalized.startswith("replace_with")
        or normalized.startswith("placeholder")
    )

def scan_text(text: str, file_name: str = "inline.txt") -> list[Finding]:
    """Scan text content and return metadata-only findings."""
    findings: list[Finding] = []
    seen: set[tuple[int, str, str]] = set()

    for line_number, line in enumerate(text.splitlines(), start=1):
        upper_line = line.upper()
        if any(marker in upper_line for marker in PRIVATE_KEY_MARKERS):
            key = (line_number, "private_key", "[content hidden]")
            if key not in seen:
                seen.add(key)
                findings.append(
                    _finding(
                        file_name,
                        line_number,
                        "private_key",
                        "high",
                        "[content hidden]",
                        "Private key material detected. Revoke/remove the old key and replace it everywhere.",
                        confidence="high",
                        )
                        )
            continue

        for rule_name, pattern, risk in RULES:
            for match in pattern.finditer(line):
                # Assignment rules capture the actual value in group 2. Other
                # rules capture the whole token/URL, which is masked immediately.
                secret = match.group(2) if match.lastindex and match.lastindex >= 2 else match.group(0)
                placeholder_value = (
    match.group(0) if rule_name == "database_url" else secret
                )
                if _is_obvious_placeholder(placeholder_value, rule_name):
                    continue
                key = (line_number, rule_name, secret)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
    _finding(
        file_name,
        line_number,
        rule_name,
        risk,
        secret,
        "Potential secret detected. If it was uploaded, revoke it before removing it from code.",
        confidence=_confidence_for_context(rule_name, file_name, line),
    )
)
    return findings


def _is_sensitive_file(file_path: Path) -> bool:
    name = file_path.name.lower()

    safe_env_files = {
        ".env.example",
        ".env.sample",
        ".env.template",
    }

    if name in safe_env_files:
        return False

    return (
        name in SENSITIVE_FILENAMES
        or (name.startswith(".env.") and name not in safe_env_files)
    )

def _contains_private_key_in_keystore(file_path: Path) -> bool | None:
    """Inspect a PKCS#12 keystore without exposing its contents.

    Returns:
        True: A private key is present.
        False: No private key is present.
        None: The keystore could not be inspected.
    """
    try:
        data = file_path.read_bytes()
        private_key, certificate, additional_certificates = (
            pkcs12.load_key_and_certificates(data, password=None)
        )
        return private_key is not None

    except (ValueError, TypeError, OSError, UnsupportedAlgorithm):
        return None

def scan_path(path: str | Path) -> list[Finding]:
    """Scan a local file/directory. Callers must only scan authorized paths."""
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")
    if not target.is_file() and not target.is_dir():
        raise ValueError("Scan target must be a regular file or directory")

    paths = (
    [target]
    if target.is_file()
    else sorted(
        p for p in target.rglob("*")
        if p.is_file() and not p.is_symlink()
    )
)
    findings: list[Finding] = []

    for file_path in paths:
        if any(part in IGNORED_PARTS for part in file_path.parts):
            continue

        relative_name = (
            str(file_path.relative_to(target))
            if target.is_dir()
            else file_path.name
        )

        if _is_sensitive_file(file_path):
            findings.append(
                _finding(
                    relative_name,
                    1,
                    "sensitive_file",
                    "high",
                    "[content hidden]",
                    "Sensitive file detected. Treat every credential inside it as exposed; use a fake-value example file instead.",
                )
            )
        try:
            if file_path.stat().st_size > MAX_FILE_SIZE_BYTES:
                findings.append(
                    Finding(
                        file=relative_name,
                        line=0,
                        secret_type="scan_error",
                        risk="medium",
                        masked_value="[content hidden]",
                        message="File exceeds the 5 MB scan limit and could not be scanned.",
                        confidence="not_applicable",
                )
            )
                continue
                
            if file_path.suffix.lower() in {".p12", ".pfx"}:
                has_private_key = _contains_private_key_in_keystore(file_path)

                if has_private_key is True:
                    findings.append(
                        _finding(
                            relative_name,
                            1,
                            "sensitive_file",
                            "high",
                            "[content hidden]",
                            "This keystore contains a private key. Treat it as exposed and replace the key.",
                        )
                    )

                elif has_private_key is None:
                    findings.append(
                        Finding(
                            file=relative_name,
                            line=0,
                            secret_type="scan_error",
                            risk="medium",
                            masked_value="[content hidden]",
                            message="This keystore could not be inspected. The scan may be incomplete.",
                            confidence="not_applicable",
                        )
                    )

                continue

            content = file_path.read_text(encoding="utf-8")

        except UnicodeDecodeError as exc:
            if b"\x00" in exc.object:
                continue
            findings.append(
                Finding(
                    file=relative_name,
                    line=0,
                    secret_type="scan_error",
                    risk="medium",
                    masked_value="[content hidden]",
                    message="This file is not UTF-8 text and could not be scanned. The scan may be incomplete.",
                )
            )
            continue
        except (PermissionError, OSError):
            findings.append(
                Finding(
                    file=relative_name,
                    line=0,
                    secret_type="scan_error",
                    risk="medium",
                    masked_value="[content hidden]",
                    message="Could not read this file. The scan may be incomplete.",
                )
            )
            continue
        

        findings.extend(scan_text(content, relative_name))

    return findings
