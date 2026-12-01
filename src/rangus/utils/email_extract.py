"""Email extraction and validation helpers."""

from __future__ import annotations

import html
import re

from rangus.utils.domain import in_domain

# Practical email regex for OSINT – prioritizes reducing false positives
# while still catching common real addresses.
EMAIL_RE = re.compile(
    r"""
    (?<![\w.-])                             # not preceded by word/dot/hyphen
    (
        [a-zA-Z0-9._%+\-]+                  # local part
        @
        [a-zA-Z0-9.\-]+                     # domain labels
        \.
        [a-zA-Z]{2,}                        # TLD
    )
    """,
    re.VERBOSE | re.IGNORECASE,
)

# Search engines wrap matched query terms in inline tags, e.g.
#   jane@<b>example</b>.<b>com</b>
# Those must be removed with no gap so the address is glued back together.
_INLINE_TAGS_RE = re.compile(r"</?(?:b|strong|em|i|span|mark|u)\b[^>]*>", re.IGNORECASE)
# Any other tag marks a boundary between pieces of text, so it becomes a space.
_OTHER_TAGS_RE = re.compile(r"<[^>]+>")

# Common human obfuscations: "jane [at] example [dot] com", "jane (at) example.com"
_AT_RE = re.compile(r"\s*[\[(]\s*at\s*[\])]\s*", re.IGNORECASE)
_DOT_RE = re.compile(r"\s*[\[(]\s*dot\s*[\])]\s*", re.IGNORECASE)


def clean_html(text: str) -> str:
    """
    Turn search-result HTML into plain text that EMAIL_RE can match.

    - removes highlight tags without leaving a gap
    - replaces all other tags with a space
    - decodes HTML entities (&#64; -> @)
    - undoes simple [at]/[dot] obfuscation
    """
    text = _INLINE_TAGS_RE.sub("", text)
    text = _OTHER_TAGS_RE.sub(" ", text)
    text = html.unescape(text)
    text = _AT_RE.sub("@", text)
    text = _DOT_RE.sub(".", text)
    return text


def extract_emails(text: str) -> list[str]:
    """
    Return unique email addresses found in text or HTML (lowercase, in order found).

    The cleaned text is scanned first. The raw (entity-decoded) HTML is also
    scanned so addresses that only appear inside tag attributes, such as
    mailto: links, are not lost when tags are stripped.
    """
    if not text:
        return []

    candidates = EMAIL_RE.findall(clean_html(text))
    candidates += EMAIL_RE.findall(html.unescape(text))

    # EMAIL_RE already guarantees one "@", a non-empty local part and a dotted
    # domain ending in letters, so lowercasing is the only normalization needed.
    # dict.fromkeys dedupes while keeping first-seen order.
    return list(dict.fromkeys(c.lower() for c in candidates))


def belongs_to_domain(email: str, domain: str) -> bool:
    """
    Return True if the email's domain matches the target
    (exact or subdomain of the target).
    """
    if "@" not in email:
        return False
    return in_domain(email.rsplit("@", 1)[1].lower(), domain.lower())