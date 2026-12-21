"""Printable string extraction from binary data, like the `strings` tool."""
import re

_ASCII_RUN = re.compile(rb"[\x20-\x7e]{%d,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}")


def extract_strings(data, min_len=8, limit=None):
    """Yield printable ASCII and UTF-16LE runs from bytes."""
    count = 0
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    for m in pat.finditer(data):
        yield m.group(0).decode("ascii", "replace"), m.start()
        count += 1
        if limit and count >= limit:
            return
    pat16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    for m in pat16.finditer(data):
        try:
            yield m.group(0).decode("utf-16-le", "replace"), m.start()
        except UnicodeDecodeError:
            continue
        count += 1
        if limit and count >= limit:
            return


def looks_binary(sample):
    """True if a byte sample looks like a binary file rather than text."""
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    text_chars = bytes(range(32, 127)) + b"\n\r\t\b\f"
    nontext = sum(1 for b in sample if b not in text_chars)
    return nontext / float(len(sample)) > 0.30
