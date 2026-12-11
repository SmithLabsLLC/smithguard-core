"""Debian RDF title grammar shared by live intake and offline fixtures."""

import re


def debian_identity(title: str) -> tuple[str, str] | None:
    match = re.fullmatch(
        r"(DSA-[0-9]{1,8}-[0-9]{1,3}) ([a-z0-9][a-z0-9+.-]{0,100}) - "
        r"(?:(?:security|regression) update|incomplete fix)",
        title,
    )
    return (match[1], match[2]) if match else None
