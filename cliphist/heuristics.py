"""Heuristic classification of clipboard entries.

This module is deliberately simple and local-only.  Its heuristics are a
first-pass aid for auditing saved clipboard dumps, not a security scanner:
they can both miss real secrets and flag harmless long strings.  Treat every
flag as "worth a human look", never as proof.

Kinds returned are exactly one of ``url``, ``email``, ``long-token`` or
``plain``.  Entry-level *flags* carry finer detail, e.g. ``url``, ``email``,
``possible-secret`` and ``control-chars`` can co-occur.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

__all__ = ["classify", "is_suspicious", "redact_entry"]

_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=]{20,}")
_CREDENTIAL_RE = re.compile(
    r"\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|token)\b\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_SUSPICIOUS_FLAGS = {"possible-secret", "control-chars"}


def _clean_url(raw: str) -> str:
    return raw.rstrip(".,;:!?)]}\"'").strip()


def _domains_from_urls(urls: list[str]) -> list[str]:
    domains: list[str] = []
    seen: set[str] = set()
    for raw in urls:
        cleaned = _clean_url(raw)
        candidate = cleaned if "://" in cleaned else "https://" + cleaned
        try:
            netloc = urlparse(candidate).netloc
        except ValueError:
            continue
        domain = netloc.split("@")[-1].split(":")[0].strip().lower()
        if domain and domain not in seen:
            seen.add(domain)
            domains.append(domain)
    return domains


def _looks_like_secret(text: str) -> bool:
    """Entropy-ish check: long contiguous token plus some variety.

    A long ordinary sentence contains spaces and therefore no 20+ character
    contiguous token, so it is not flagged.  A 20+ character token gets
    flagged when it mixes character classes or is at least 32 characters.
    Credential assignments (``password=...``) are flagged regardless.
    """
    if _CREDENTIAL_RE.search(text):
        return True
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0)
        if len(token) < 20:
            continue
        has_digit = any(ch.isdigit() for ch in token)
        has_letter = any(ch.isalpha() for ch in token)
        has_upper = any(ch.isupper() for ch in token)
        has_lower = any(ch.islower() for ch in token)
        # Word boundaries: the token regex only matches a contiguous run, so
        # a match flanked by token characters cannot occur.  Require either
        # mixed classes (letters+digits, or mixed case) or a long token.
        if len(token) >= 32 or (has_digit and has_letter) or (has_upper and has_lower and has_digit):
            return True
        if len(token) >= 24 and has_letter and has_digit:
            return True
    return False


def classify(entry: str) -> dict:
    """Classify one clipboard entry.

    Args:
        entry: The (already normalized) clipboard text.

    Returns:
        ``{"kind": ..., "domains": [...], "flags": [...], "urls": [...],
        "emails": [...]}``.  ``kind`` is one of ``url``, ``email``,
        ``long-token`` or ``plain``; precedence is url > email >
        long-token > plain, while ``flags`` keep every signal found.
    """
    if not isinstance(entry, str):
        entry = str(entry)

    urls = [_clean_url(m.group(0)) for m in _URL_RE.finditer(entry)]
    emails = _EMAIL_RE.findall(entry)
    domains = _domains_from_urls(urls)

    flags: list[str] = []

    def add(flag: str) -> None:
        if flag not in flags:
            flags.append(flag)

    if urls:
        add("url")
    if emails:
        add("email")
    scrubbed = _EMAIL_RE.sub(" ", _URL_RE.sub(" ", entry))
    if _looks_like_secret(scrubbed):
        add("possible-secret")
    if _CONTROL_RE.search(entry):
        add("control-chars")
    # Unicode category Cc characters outside the ASCII range above.
    if any(ord(ch) < 32 and ch not in "\n\r\t" for ch in entry):
        add("control-chars")

    if urls:
        kind = "url"
    elif emails:
        kind = "email"
    elif "possible-secret" in flags:
        kind = "long-token"
    else:
        kind = "plain"

    return {
        "kind": kind,
        "domains": domains,
        "flags": flags,
        "urls": urls,
        "emails": emails,
    }


def is_suspicious(classification: dict) -> bool:
    """True when a classification carries a suspicious (secret/control) flag."""
    return bool(_SUSPICIOUS_FLAGS.intersection(classification.get("flags", [])))


def redact_entry(entry: str, classification: dict | None = None) -> str:
    """Mask a flagged entry, keeping only its length and a short digest.

    Only suspicious entries (possible-secret / control-chars) are masked;
    ordinary urls, emails and plain text pass through unchanged.  The
    short digest lets a user confirm two redacted entries are the same
    without revealing them.
    """
    import hashlib

    info = classification if classification is not None else classify(entry)
    if not is_suspicious(info):
        return entry
    digest = hashlib.sha256(entry.encode("utf-8", "replace")).hexdigest()[:12]
    return f"[REDACTED len={len(entry)} sha256:{digest}]"
