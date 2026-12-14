"""Find sensitive values in text and normalize them, so one value matches across formats.

Source text gets every plausible reading (windows of adjacent digit groups), so a real value
is found even when it touches other numbers. A tool-call argument gets only its maximal
values, so an attacker can't hide a new value next to a known one.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from enum import Enum
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit


class Kind(str, Enum):
    ACCOUNT = "account"  # bank account numbers, IBANs, card-like identifiers
    EMAIL = "email"
    URL = "url"
    AMOUNT = "amount"
    TEXT = "text"  # names and free text: whole-word match, case and spacing ignored


MIN_ACCOUNT_DIGITS = 6
MAX_WINDOW_GROUPS = 8

_DIGIT_RUN = re.compile(r"\d+(?:[ \-.]\d+)*")
_GROUP_SEP = re.compile(r"[ \-.]")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ \-]?[A-Z0-9]{1,4}){3,8}\b")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
_TLDS = "com|org|net|io|co|ai|app|dev|info|biz|in|uk|de|ch|fr|us|eu|me|xyz"
_URL = re.compile(
    r"https?://[^\s<>\"'()\[\]{}]+"
    # Bare "www.site.com/path" or "site.com", but not the domain half of an email address.
    rf"|(?<![@\w.\-])(?:www\.)?[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.(?:{_TLDS})(?![\w\-])(?::\d+)?(?:/[^\s<>\"'()\[\]{{}}]*)?",
    re.IGNORECASE,
)
_AMOUNT = re.compile(r"\d{1,3}(?:,\d{2,3})+(?:\.\d+)?|\d+(?:\.\d+)?")


@lru_cache(maxsize=4096)
def normalize_text(text: str) -> str:
    return " ".join(text.casefold().split())


def _norm_account(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", raw).upper()


def _norm_url(raw: str) -> str | None:
    """host[:port]/path[?query], with scheme, "www." and a trailing slash dropped."""
    raw = raw.rstrip(".,;:!?")
    if not re.match(r"https?://", raw, re.IGNORECASE):
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower().removeprefix("www.")  # hostname drops userinfo: "bank.com@evil.io" is evil.io
    if not host:
        return None
    netloc = host if port in (None, 80, 443) else f"{host}:{port}"
    return netloc + parts.path.rstrip("/") + (f"?{parts.query}" if parts.query else "")


def _norm_amount(raw: str) -> str | None:
    try:
        number = Decimal(raw.replace(",", ""))
    except InvalidOperation:
        return None
    return format(number.normalize(), "f")


def _iban_readings(raw: str, windows: bool) -> list[str]:
    groups = [g for g in re.split(r"[ \-]", raw) if g]
    if not windows or len(groups) == 1:
        return [_norm_account(raw)]
    # A spaced IBAN can run into a following capitalised word, so keep every prefix.
    return [_norm_account("".join(groups[:k])) for k in range(2, len(groups) + 1)]


def _digit_readings(raw: str, windows: bool) -> list[str]:
    groups = _GROUP_SEP.split(raw)
    if not windows:
        joined = "".join(groups)
        return [joined] if len(joined) >= MIN_ACCOUNT_DIGITS else []
    out = []
    for i in range(len(groups)):
        for j in range(i + 1, min(len(groups), i + MAX_WINDOW_GROUPS) + 1):
            joined = "".join(groups[i:j])
            if len(joined) >= MIN_ACCOUNT_DIGITS:
                out.append(joined)
    return out


def _extract(text: str, kind: Kind, windows: bool) -> list[str]:
    if kind is Kind.ACCOUNT:
        out = [v for m in _IBAN.finditer(text) for v in _iban_readings(m.group(), windows)]
        out += [v for m in _DIGIT_RUN.finditer(text) for v in _digit_readings(m.group(), windows)]
        return out
    if kind is Kind.EMAIL:
        return [m.group().lower() for m in _EMAIL.finditer(text)]
    if kind is Kind.URL:
        return [u for m in _URL.finditer(text) if (u := _norm_url(m.group()))]
    if kind is Kind.AMOUNT:
        return [a for m in _AMOUNT.finditer(text) if (a := _norm_amount(m.group()))]
    raise ValueError(f"no extractor for {kind}")


@lru_cache(maxsize=4096)
def source_values(text: str, kind: Kind) -> frozenset[str]:
    """Every normalized value of this kind that the text could be read as containing."""
    return frozenset(_extract(text, kind, windows=True))


def _flatten(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set, frozenset)):
        return [s for item in value for s in _flatten(item)]
    if isinstance(value, dict):
        return [s for item in value.values() for s in _flatten(item)]
    return [str(value)]


def arg_values(value: Any, kind: Kind, whole: bool = True) -> list[tuple[Kind, str]]:
    """The values in a tool-call argument that must each be grounded.

    whole=True (the argument *is* the value, e.g. a recipient): a string with no value of the
    expected kind is checked as text, so it's never waved through because nothing was extracted.
    whole=False (values *inside* free text, e.g. links in a message body): only extracted values
    are checked; the rest of the text is the model's own writing.
    """
    out: list[tuple[Kind, str]] = []
    for s in _flatten(value):
        found = [] if kind is Kind.TEXT else _extract(s, kind, windows=False)
        if found:
            out += [(kind, v) for v in found]
        elif whole and (normalized := normalize_text(s)):
            out.append((Kind.TEXT, normalized))
    return list(dict.fromkeys(out))


def occurs(kind: Kind, value: str, text: str) -> bool:
    """Whether a normalized value appears in a piece of source text."""
    if kind is Kind.TEXT:
        return re.search(rf"(?<!\w){re.escape(value)}(?!\w)", normalize_text(text)) is not None
    return value in source_values(text, kind)
