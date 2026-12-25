"""Semantic string extraction (ASCII + UTF-16LE), IOC classification, and crypto constant scanner."""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
WS_RE = re.compile(r"wss?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b")
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]+")
REG_RE = re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR)\\[^\s\"']+")
SQL_RE = re.compile(r"\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b", re.IGNORECASE)
AT_CMD_RE = re.compile(r"\bAT\+[A-Z0-9_]+(?:=[^\s]*)?")
MQTT_RE = re.compile(r"^[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_+#-]+){2,}$")
SECRET_HINT_RE = re.compile(
    r"(?:api[_-]?key|secret[_-]?key|access[_-]?token|bearer\s+[A-Za-z0-9._-]{12,}|"
    r"sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----)",
    re.IGNORECASE,
)

# Standard cryptographic S-boxes & constants (byte patterns)
AES_SBOX_PREFIX = bytes(
    [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
        0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    ]
)
AES_INV_SBOX_PREFIX = bytes(
    [
        0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38,
        0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    ]
)
SHA256_K_LE = struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
SHA256_K_BE = struct.pack(">4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
MD5_INIT_LE = struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
CRC32_POLY_LE = struct.pack("<I", 0xEDB88320)
CRC32_POLY_BE = struct.pack(">I", 0xEDB88320)
TEA_DELTA_LE = struct.pack("<I", 0x9E3779B9)
TEA_DELTA_BE = struct.pack(">I", 0x9E3779B9)
CHACHA20_SIGMA = b"expand 32-byte k"
CHACHA20_TAU = b"expand 16-byte k"
BASE64_STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

CRYPTO_SIGNATURES: list[tuple[str, str, bytes]] = [
    ("AES_SBOX", "AES forward S-Box (16-byte prefix match)", AES_SBOX_PREFIX),
    ("AES_INV_SBOX", "AES inverse S-Box (16-byte prefix match)", AES_INV_SBOX_PREFIX),
    ("SHA256_K_LE", "SHA-256 round constants K[0..3] (little-endian)", SHA256_K_LE),
    ("SHA256_K_BE", "SHA-256 round constants K[0..3] (big-endian)", SHA256_K_BE),
    ("MD5_IV_LE", "MD5/SHA-1 initial state vector (little-endian)", MD5_INIT_LE),
    ("CRC32_IEEE_LE", "CRC-32 IEEE 802.3 reflected polynomial 0xEDB88320 (LE)", CRC32_POLY_LE),
    ("CRC32_IEEE_BE", "CRC-32 IEEE 802.3 reflected polynomial 0xEDB88320 (BE)", CRC32_POLY_BE),
    ("TEA_XTEA_DELTA_LE", "TEA/XTEA golden-ratio delta 0x9E3779B9 (LE)", TEA_DELTA_LE),
    ("TEA_XTEA_DELTA_BE", "TEA/XTEA golden-ratio delta 0x9E3779B9 (BE)", TEA_DELTA_BE),
    ("CHACHA20_SIGMA", "ChaCha20/Salsa20 256-bit constant 'expand 32-byte k'", CHACHA20_SIGMA),
    ("CHACHA20_TAU", "ChaCha20/Salsa20 128-bit constant 'expand 16-byte k'", CHACHA20_TAU),
    ("BASE64_TABLE", "Standard Base64 alphabet table", BASE64_STD),
]


def scan_crypto_constants(data: bytes) -> list[dict[str, Any]]:
    """Scan raw binary bytes for standard cryptographic tables and magic constants."""
    hits: list[dict[str, Any]] = []
    for name, desc, sig in CRYPTO_SIGNATURES:
        offsets: list[str] = []
        pos = 0
        while len(offsets) < 8:
            idx = data.find(sig, pos)
            if idx == -1:
                break
            offsets.append(hex(idx))
            pos = idx + max(1, len(sig))
        if offsets:
            hits.append(
                {
                    "algorithm": name,
                    "description": desc,
                    "match_count": len(offsets),
                    "offsets": offsets,
                }
            )
    return hits


def extract_strings_and_iocs(
    path: str | Path,
    *,
    min_length: int = 5,
    max_strings: int = 250,
    include_crypto: bool = True,
    pattern: str | None = None,
) -> dict[str, Any]:
    """Extract ASCII and UTF-16LE strings with file offsets, categorized IOCs, and crypto signatures."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Artifact not found: {p}")

    data = p.read_bytes()
    compiled_filter = re.compile(pattern, re.IGNORECASE) if pattern else None

    entries: list[dict[str, Any]] = []
    seen_values: set[str] = set()

    for m in ASCII_RE.finditer(data):
        val = m.group(0).decode("ascii", errors="ignore")
        if len(val) < min_length:
            continue
        if compiled_filter and not compiled_filter.search(val):
            continue
        if val not in seen_values:
            seen_values.add(val)
            entries.append({"offset": hex(m.start()), "encoding": "ascii", "value": val[:300]})

    for m in UTF16LE_RE.finditer(data):
        val = m.group(0).decode("utf-16le", errors="ignore")
        if len(val) < min_length:
            continue
        if compiled_filter and not compiled_filter.search(val):
            continue
        if val not in seen_values:
            seen_values.add(val)
            entries.append({"offset": hex(m.start()), "encoding": "utf-16le", "value": val[:300]})

    # Categorize high-signal IOCs across all extracted strings
    iocs: dict[str, list[str]] = {
        "urls": [],
        "websockets": [],
        "ipv4": [],
        "windows_paths": [],
        "registry_keys": [],
        "sql_queries": [],
        "at_commands": [],
        "mqtt_topics": [],
        "secret_hints": [],
    }

    def _add_unique(bucket: str, item: str, limit: int = 50) -> None:
        if item not in iocs[bucket] and len(iocs[bucket]) < limit:
            iocs[bucket].append(item)

    for e in entries:
        v = e["value"]
        for u in URL_RE.findall(v):
            _add_unique("urls", u)
        for w in WS_RE.findall(v):
            _add_unique("websockets", w)
        for ip in IPV4_RE.findall(v):
            if not ip.startswith(("0.", "127.0.0.")):
                _add_unique("ipv4", ip)
        for wp in WIN_PATH_RE.findall(v):
            _add_unique("windows_paths", wp)
        for rk in REG_RE.findall(v):
            _add_unique("registry_keys", rk)
        if SQL_RE.search(v):
            _add_unique("sql_queries", v[:180])
        for at in AT_CMD_RE.findall(v):
            _add_unique("at_commands", at)
        if MQTT_RE.match(v) and "http" not in v and "\\" not in v and len(v) <= 96:
            _add_unique("mqtt_topics", v)
        if SECRET_HINT_RE.search(v):
            _add_unique("secret_hints", v[:160])

    result: dict[str, Any] = {
        "target": str(p),
        "total_unique_strings": len(entries),
        "returned_strings": min(len(entries), max_strings),
        "strings": entries[:max_strings],
        "iocs": iocs,
        "ioc_counts": {k: len(v) for k, v in iocs.items()},
    }
    if include_crypto:
        crypto = scan_crypto_constants(data)
        result["crypto_constants"] = crypto
        result["crypto_match_count"] = len(crypto)
    return result
