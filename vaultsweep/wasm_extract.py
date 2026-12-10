"""Extract printable ASCII strings from WebAssembly (.wasm) binaries for secret scanning."""

import re
from pathlib import Path

WASM_MAGIC = b"\x00asm"
_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{12,}")


def extract_wasm_strings(data: bytes, min_len: int = 12) -> list[str]:
    """Extract printable ASCII strings from raw WASM bytes."""
    if not data:
        return []
    pattern = _PRINTABLE_ASCII_RE if min_len == 12 else re.compile(
        rb"[\x20-\x7e]{" + str(min_len).encode("ascii") + rb",}"
    )
    return [m.group(0).decode("ascii", errors="ignore") for m in pattern.finditer(data)]


def extract_wasm_file_strings(path: Path, min_len: int = 12) -> list[str]:
    """Read a .wasm file and return extracted ASCII strings."""
    try:
        data = path.read_bytes()
    except OSError:
        return []
    return extract_wasm_strings(data, min_len=min_len)
