"""Zero-Dependency Lightweight Deobfuscation & Crypto-Artifact Scanner.

Deterministic offline static unmasker for stripped firmware & desktop binaries:
  - Single-byte XOR crib scanner (fast C-level byte-pattern search across all 255 keys)
  - Rolling multi-byte XOR crib recovery (key lengths 2..16 via key-independent differential matching)
  - Explicit XOR key decryption sweep (optional `--xor-key`)
  - Stack-string reconstructor for x86/x64 (`MOV [ebp/rbp/rsp+disp], imm8/imm32`, `MOVABS r64, imm64`)
    and ARM Thumb/Thumb-2 (`MOVS Rd, #imm8` + `STRB`)
  - Base64, Hex-encoded ASCII, and bomb-protected Zlib/Gzip embedded payload extractor
  - Extended cryptographic & industrial checksum artifact locator (AES S-Box/InvSBox/Te0/Rcon,
    SM4 S-Box/FK, ChaCha20/Salsa20, SHA-256/SHA-512/MD5, TEA/XTEA, Blowfish, CRC-32/CRC-32C,
    CRC-16/MODBUS, CRC-16/CCITT, CRC-16/KERMIT tables)

Authorized interoperability, firmware recovery, security research, and defensive auditing ONLY.
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
import zlib
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import compute_hashes
from agent_re_flow.strings_crypto import (
    AES_INV_SBOX_PREFIX,
    AES_SBOX_PREFIX,
    BASE64_STD,
    CHACHA20_SIGMA,
    CHACHA20_TAU,
    CRC32_POLY_BE,
    CRC32_POLY_LE,
    MD5_INIT_LE,
    SECRET_HINT_RE,
    SHA256_K_BE,
    SHA256_K_LE,
    TEA_DELTA_BE,
    TEA_DELTA_LE,
    URL_RE,
)

# ---------------------------------------------------------------------------
# Extended Cryptographic & Checksum Artifact Table (Zero-Dep, Low False-Positive)
# ---------------------------------------------------------------------------

AES_RCON = bytes([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36])
AES_TE0_PREFIX_LE = struct.pack("<4I", 0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D)
AES_TE0_PREFIX_BE = struct.pack(">4I", 0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D)

SM4_SBOX_PREFIX = bytes(
    [
        0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7,
        0x16, 0xB6, 0x14, 0xC2, 0x28, 0xFB, 0x2C, 0x05,
    ]
)
SM4_FK_LE = struct.pack("<4I", 0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)
SM4_FK_BE = struct.pack(">4I", 0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)

SHA256_IV_LE = struct.pack("<4I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)
SHA256_IV_BE = struct.pack(">4I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)
SHA512_K_LE = struct.pack("<2Q", 0x428A2F98D728AE22, 0x7137449123EF65CD)
SHA512_K_BE = struct.pack(">2Q", 0x428A2F98D728AE22, 0x7137449123EF65CD)
MD5_INIT_BE = struct.pack(">4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
MD5_T_LE = struct.pack("<4I", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)

TEA_NEG_DELTA_LE = struct.pack("<I", 0x61C88647)
TEA_NEG_DELTA_BE = struct.pack(">I", 0x61C88647)
BLOWFISH_P_LE = struct.pack("<4I", 0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)
BLOWFISH_P_BE = struct.pack(">4I", 0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)

CRC32_TABLE_LE = struct.pack("<4I", 0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA)
CRC32_TABLE_BE = struct.pack(">4I", 0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA)
CRC32C_POLY_LE = struct.pack("<I", 0x82F63B78)
CRC32C_TABLE_LE = struct.pack("<4I", 0x00000000, 0xF26B8303, 0xE13B70F7, 0x1350F3F4)

CRC16_MODBUS_TABLE_LE = struct.pack("<8H", 0x0000, 0xC0C1, 0xC181, 0x0140, 0xC301, 0x03C0, 0x0280, 0xC241)
CRC16_MODBUS_TABLE_BE = struct.pack(">8H", 0x0000, 0xC0C1, 0xC181, 0x0140, 0xC301, 0x03C0, 0x0280, 0xC241)
CRC16_CCITT_TABLE_LE = struct.pack("<8H", 0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50A5, 0x60C6, 0x70E7)
CRC16_CCITT_TABLE_BE = struct.pack(">8H", 0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50A5, 0x60C6, 0x70E7)
CRC16_KERMIT_TABLE_LE = struct.pack("<8H", 0x0000, 0x1189, 0x2312, 0x329B, 0x4624, 0x57AD, 0x6536, 0x74BF)
CRC16_KERMIT_TABLE_BE = struct.pack(">8H", 0x0000, 0x1189, 0x2312, 0x329B, 0x4624, 0x57AD, 0x6536, 0x74BF)
BASE64_URL = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

# (id, category, confidence, description, signature_bytes)
EXTENDED_CRYPTO_ARTIFACTS: list[tuple[str, str, str, str, bytes]] = [
    ("AES_SBOX", "symmetric_cipher", "high", "AES forward S-Box (16-byte prefix)", AES_SBOX_PREFIX),
    ("AES_INV_SBOX", "symmetric_cipher", "high", "AES inverse S-Box (16-byte prefix)", AES_INV_SBOX_PREFIX),
    ("AES_TE0_LE", "symmetric_cipher", "high", "AES Te0 T-table prefix (LE)", AES_TE0_PREFIX_LE),
    ("AES_TE0_BE", "symmetric_cipher", "high", "AES Te0 T-table prefix (BE)", AES_TE0_PREFIX_BE),
    ("AES_RCON", "symmetric_cipher", "high", "AES key-schedule Rcon[1..10]", AES_RCON),
    ("SM4_SBOX", "symmetric_cipher", "high", "SM4 (GB/T 32907) S-Box prefix", SM4_SBOX_PREFIX),
    ("SM4_FK_LE", "symmetric_cipher", "high", "SM4 system parameter FK[0..3] (LE)", SM4_FK_LE),
    ("SM4_FK_BE", "symmetric_cipher", "high", "SM4 system parameter FK[0..3] (BE)", SM4_FK_BE),
    ("CHACHA20_SIGMA", "symmetric_cipher", "high", "ChaCha20/Salsa20 256-bit 'expand 32-byte k'", CHACHA20_SIGMA),
    ("CHACHA20_TAU", "symmetric_cipher", "high", "ChaCha20/Salsa20 128-bit 'expand 16-byte k'", CHACHA20_TAU),
    ("TEA_XTEA_DELTA_LE", "symmetric_cipher", "medium", "TEA/XTEA delta 0x9E3779B9 (LE)", TEA_DELTA_LE),
    ("TEA_XTEA_DELTA_BE", "symmetric_cipher", "medium", "TEA/XTEA delta 0x9E3779B9 (BE)", TEA_DELTA_BE),
    ("TEA_XTEA_NEG_DELTA_LE", "symmetric_cipher", "medium", "TEA/XTEA negated delta 0x61C88647 (LE)", TEA_NEG_DELTA_LE),
    ("TEA_XTEA_NEG_DELTA_BE", "symmetric_cipher", "medium", "TEA/XTEA negated delta 0x61C88647 (BE)", TEA_NEG_DELTA_BE),
    ("BLOWFISH_P_LE", "symmetric_cipher", "high", "Blowfish Pi P-array prefix (LE)", BLOWFISH_P_LE),
    ("BLOWFISH_P_BE", "symmetric_cipher", "high", "Blowfish Pi P-array prefix (BE)", BLOWFISH_P_BE),
    ("SHA256_K_LE", "hash", "high", "SHA-256 round constants K[0..3] (LE)", SHA256_K_LE),
    ("SHA256_K_BE", "hash", "high", "SHA-256 round constants K[0..3] (BE)", SHA256_K_BE),
    ("SHA256_IV_LE", "hash", "high", "SHA-256 initial hash H0..H3 (LE)", SHA256_IV_LE),
    ("SHA256_IV_BE", "hash", "high", "SHA-256 initial hash H0..H3 (BE)", SHA256_IV_BE),
    ("SHA512_K_LE", "hash", "high", "SHA-512 round constants K[0..1] (LE)", SHA512_K_LE),
    ("SHA512_K_BE", "hash", "high", "SHA-512 round constants K[0..1] (BE)", SHA512_K_BE),
    ("MD5_IV_LE", "hash", "high", "MD5/SHA-1 initial state vector (LE)", MD5_INIT_LE),
    ("MD5_IV_BE", "hash", "high", "MD5/SHA-1 initial state vector (BE)", MD5_INIT_BE),
    ("MD5_T_LE", "hash", "high", "MD5 sine T-table prefix T[0..3] (LE)", MD5_T_LE),
    ("CRC32_IEEE_TABLE_LE", "checksum_table", "high", "CRC-32 IEEE 802.3 256-entry lookup table (LE)", CRC32_TABLE_LE),
    ("CRC32_IEEE_TABLE_BE", "checksum_table", "high", "CRC-32 IEEE 802.3 256-entry lookup table (BE)", CRC32_TABLE_BE),
    ("CRC32_IEEE_LE", "checksum_table", "medium", "CRC-32 IEEE reflected polynomial 0xEDB88320 (LE)", CRC32_POLY_LE),
    ("CRC32_IEEE_BE", "checksum_table", "medium", "CRC-32 IEEE reflected polynomial 0xEDB88320 (BE)", CRC32_POLY_BE),
    ("CRC32C_TABLE_LE", "checksum_table", "high", "CRC-32C Castagnoli lookup table (LE)", CRC32C_TABLE_LE),
    ("CRC32C_POLY_LE", "checksum_table", "medium", "CRC-32C Castagnoli polynomial 0x82F63B78 (LE)", CRC32C_POLY_LE),
    ("CRC16_MODBUS_TABLE_LE", "checksum_table", "high", "CRC-16/MODBUS (0xA001) lookup table (LE)", CRC16_MODBUS_TABLE_LE),
    ("CRC16_MODBUS_TABLE_BE", "checksum_table", "high", "CRC-16/MODBUS (0xA001) lookup table (BE)", CRC16_MODBUS_TABLE_BE),
    ("CRC16_CCITT_TABLE_LE", "checksum_table", "high", "CRC-16/CCITT (0x1021) lookup table (LE)", CRC16_CCITT_TABLE_LE),
    ("CRC16_CCITT_TABLE_BE", "checksum_table", "high", "CRC-16/CCITT (0x1021) lookup table (BE)", CRC16_CCITT_TABLE_BE),
    ("CRC16_KERMIT_TABLE_LE", "checksum_table", "high", "CRC-16/KERMIT (0x8408) lookup table (LE)", CRC16_KERMIT_TABLE_LE),
    ("CRC16_KERMIT_TABLE_BE", "checksum_table", "high", "CRC-16/KERMIT (0x8408) lookup table (BE)", CRC16_KERMIT_TABLE_BE),
    ("BASE64_TABLE", "encoding", "high", "Standard Base64 alphabet table", BASE64_STD),
    ("BASE64_URL_TABLE", "encoding", "high", "URL-safe Base64 alphabet table", BASE64_URL),
]

DEFAULT_SINGLE_XOR_CRIBS: tuple[bytes, ...] = (
    b"https://",
    b"http://",
    b"wss://",
    b"-----BEGIN ",
    b"api_key",
    b"API_KEY",
    b"secret_key",
    b"SECRET_KEY",
    b"password",
    b"PASSWORD",
    b"Bearer ",
    b"AT+QMT",
    b"MODBUS",
    b"FreeRTOS",
    b"SELECT ",
    b"cmd.exe",
    b"/bin/sh",
)

DEFAULT_ROLLING_XOR_CRIBS: tuple[bytes, ...] = (
    b"https://",
    b"http://",
    b"-----BEGIN ",
    b"password=",
    b"api_key=",
    b"secret_key=",
    b"FreeRTOS",
    b"MODBUS_RTU",
    b"AT+QMTOPEN",
    b"SELECT ",
)

_BASE64_CAND_RE = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CAND_RE = re.compile(rb"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){8,256}(?![0-9a-fA-F])")


def _is_printable_ascii_byte(b: int) -> bool:
    return (0x20 <= b <= 0x7E) or b in (0x09, 0x0A, 0x0D)


def _printable_ratio(raw: bytes) -> float:
    if not raw:
        return 0.0
    return sum(1 for b in raw if _is_printable_ascii_byte(b)) / len(raw)


def _classify_unmasked_tags(text: str) -> list[str]:
    tags: list[str] = []
    if URL_RE.search(text) or "wss://" in text.lower():
        tags.append("url")
    if SECRET_HINT_RE.search(text) or any(k in text.lower() for k in ("password", "secret", "token", "api_key")):
        tags.append("secret_hint")
    if "-----BEGIN " in text:
        tags.append("pem")
    if "AT+" in text:
        tags.append("at_command")
    if any(k in text.upper() for k in ("MODBUS", "MQTT", "CAN", "FREERTOS", "STM32", "ESP32")):
        tags.append("embedded_protocol")
    return tags


def scan_crypto_artifacts(data: bytes) -> list[dict[str, Any]]:
    """Locate cryptographic S-boxes, round constants, IVs, and industrial CRC lookup tables."""
    hits: list[dict[str, Any]] = []
    for cid, cat, conf, desc, sig in EXTENDED_CRYPTO_ARTIFACTS:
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
                    "algorithm": cid,
                    "category": cat,
                    "confidence": conf,
                    "description": desc,
                    "match_count": len(offsets),
                    "offsets": offsets,
                }
            )
    return hits


def _is_raw_padding_boundary(blob: bytes, pos: int, direction: int) -> bool:
    """Detect >=2 consecutive 0x00 or 0xFF raw padding bytes so XOR expansion stops cleanly."""
    b = blob[pos]
    if b not in (0x00, 0xFF):
        return False
    nxt = pos + direction
    if 0 <= nxt < len(blob) and blob[nxt] == b:
        return True
    return False


def scan_single_byte_xor(
    data: bytes,
    *,
    cribs: list[bytes] | None = None,
    max_hits: int = 40,
) -> list[dict[str, Any]]:
    """Fast crib-first single-byte XOR unmasking across keys 0x01..0xFF."""
    blob = data[: min(len(data), 4 * 1024 * 1024)]
    use_cribs = [c for c in (cribs or list(DEFAULT_SINGLE_XOR_CRIBS)) if len(c) >= 4]
    hits: list[dict[str, Any]] = []
    covered_ranges: list[tuple[int, int, int]] = []  # (start, end, key)

    for crib in use_cribs:
        if len(hits) >= max_hits:
            break
        crib_str = crib.decode("ascii", errors="replace")
        for key in range(1, 256):
            if len(hits) >= max_hits:
                break
            needle = bytes(b ^ key for b in crib)
            pos = 0
            while len(hits) < max_hits:
                idx = blob.find(needle, pos)
                if idx == -1:
                    break
                pos = idx + 1
                # Skip if already covered with same key
                if any(s <= idx < e and k == key for s, e, k in covered_ranges):
                    continue
                # Expand printable ASCII span left and right (stopping at raw 0x00/0xFF padding runs)
                lo = idx
                while (
                    lo > 0
                    and (idx - lo) < 128
                    and not _is_raw_padding_boundary(blob, lo - 1, -1)
                    and _is_printable_ascii_byte(blob[lo - 1] ^ key)
                ):
                    lo -= 1
                hi = idx + len(needle)
                while (
                    hi < len(blob)
                    and (hi - lo) < 256
                    and not _is_raw_padding_boundary(blob, hi, 1)
                    and _is_printable_ascii_byte(blob[hi] ^ key)
                ):
                    hi += 1
                decoded = bytes(b ^ key for b in blob[lo:hi])
                text = decoded.decode("ascii", errors="replace").strip()
                if len(text) < max(6, len(crib)):
                    continue
                covered_ranges.append((lo, hi, key))
                hits.append(
                    {
                        "method": "single_byte_xor",
                        "offset": hex(lo),
                        "length": hi - lo,
                        "key_hex": f"0x{key:02x}",
                        "crib": crib_str,
                        "decoded": text[:240],
                        "tags": _classify_unmasked_tags(text),
                    }
                )
    hits.sort(key=lambda h: int(h["offset"], 16))
    return hits[:max_hits]


def scan_rolling_xor(
    data: bytes,
    *,
    cribs: list[bytes] | None = None,
    min_key_len: int = 2,
    max_key_len: int = 16,
    max_hits: int = 30,
) -> list[dict[str, Any]]:
    """Recover repeating multi-byte XOR keys (2..16 bytes) via key-independent differential crib matching."""
    blob = data[: min(len(data), 2 * 1024 * 1024)]
    if len(blob) < 8:
        return []
    use_cribs = [c for c in (cribs or list(DEFAULT_ROLLING_XOR_CRIBS)) if len(c) >= 6]
    if not use_cribs:
        return []

    hits: list[dict[str, Any]] = []
    seen_spans: set[tuple[int, str]] = set()
    max_l = min(max_key_len, max(len(c) - 2 for c in use_cribs))

    for key_len in range(max(2, min_key_len), max_l + 1):
        if len(hits) >= max_hits or len(blob) <= key_len + 2:
            break
        # C-speed big-int XOR computes blob[i] ^ blob[i + key_len] across the whole buffer at once
        n_diff = len(blob) - key_len
        a_int = int.from_bytes(blob[:n_diff], "little")
        b_int = int.from_bytes(blob[key_len:], "little")
        diff_buf = (a_int ^ b_int).to_bytes(n_diff, "little")

        for crib in use_cribs:
            if len(hits) >= max_hits or len(crib) < key_len + 2:
                continue
            diff_len = len(crib) - key_len
            crib_diff = bytes(crib[i] ^ crib[i + key_len] for i in range(diff_len))
            crib_str = crib.decode("ascii", errors="replace")
            pos = 0
            while len(hits) < max_hits:
                idx = diff_buf.find(crib_diff, pos)
                if idx == -1:
                    break
                pos = idx + 1
                # Recover key aligned to `idx`
                key_at_idx = bytes(blob[idx + j] ^ crib[j] for j in range(key_len))
                # Reject trivial zero key or constant single-byte key (covered by single_byte_xor)
                if all(k == 0 for k in key_at_idx) or len(set(key_at_idx)) == 1:
                    continue
                # Reject sub-period keys (e.g. "ABAB" already found at key_len=2)
                is_subperiod = False
                for sub in range(1, key_len):
                    if key_len % sub == 0 and key_at_idx == key_at_idx[:sub] * (key_len // sub):
                        is_subperiod = True
                        break
                if is_subperiod:
                    continue

                # Expand left & right using the repeating key aligned to `idx` (stop at 0x00/0xFF padding runs)
                lo = idx
                while lo > 0 and (idx - lo) < 96:
                    if _is_raw_padding_boundary(blob, lo - 1, -1):
                        break
                    k_byte = key_at_idx[(lo - 1 - idx) % key_len]
                    if _is_printable_ascii_byte(blob[lo - 1] ^ k_byte):
                        lo -= 1
                    else:
                        break
                hi = idx + len(crib)
                while hi < len(blob) and (hi - lo) < 256:
                    if _is_raw_padding_boundary(blob, hi, 1):
                        break
                    k_byte = key_at_idx[(hi - idx) % key_len]
                    if _is_printable_ascii_byte(blob[hi] ^ k_byte):
                        hi += 1
                    else:
                        break

                # Align key to the start of the recovered string `lo`
                shift = (lo - idx) % key_len
                key_at_lo = key_at_idx[shift:] + key_at_idx[:shift]
                decoded = bytes(blob[p] ^ key_at_lo[(p - lo) % key_len] for p in range(lo, hi))
                text = decoded.decode("ascii", errors="replace").strip()
                min_expanded = len(crib) + (4 if diff_len == 2 else 0)
                if len(text) < min_expanded or crib_str not in text:
                    continue

                span_key = (lo, key_at_lo.hex())
                if span_key in seen_spans:
                    continue
                seen_spans.add(span_key)
                key_ascii = key_at_lo.decode("ascii") if all(0x20 <= b <= 0x7E for b in key_at_lo) else ""
                hits.append(
                    {
                        "method": "rolling_xor",
                        "offset": hex(lo),
                        "length": hi - lo,
                        "key_length": key_len,
                        "key_hex": key_at_lo.hex(),
                        "key_ascii": key_ascii,
                        "crib": crib_str,
                        "decoded": text[:240],
                        "tags": _classify_unmasked_tags(text),
                    }
                )
    hits.sort(key=lambda h: int(h["offset"], 16))
    return hits[:max_hits]


def scan_explicit_xor_key(
    data: bytes,
    key_bytes: bytes,
    *,
    min_len: int = 6,
    max_hits: int = 40,
) -> list[dict[str, Any]]:
    """Decrypt a binary slice with a user-supplied repeating XOR key and extract printable ASCII runs."""
    if not key_bytes:
        return []
    blob = data[: min(len(data), 2 * 1024 * 1024)]
    klen = len(key_bytes)
    unmasked = bytes(b ^ key_bytes[i % klen] for i, b in enumerate(blob))
    hits: list[dict[str, Any]] = []
    for m in re.finditer(rb"[\x20-\x7e]{6,}", unmasked):
        val = m.group(0).decode("ascii", errors="ignore")
        if len(val) < min_len:
            continue
        hits.append(
            {
                "method": "explicit_xor_key",
                "offset": hex(m.start()),
                "length": len(val),
                "key_hex": key_bytes.hex(),
                "decoded": val[:240],
                "tags": _classify_unmasked_tags(val),
            }
        )
        if len(hits) >= max_hits:
            break
    return hits


def reconstruct_stack_strings(data: bytes, *, min_len: int = 5, max_hits: int = 40) -> list[dict[str, Any]]:
    """Reconstruct stack-built strings from x86/x64 MOV imm and ARM Thumb MOVS+STRB patterns."""
    blob = data[: min(len(data), 2 * 1024 * 1024)]
    n = len(blob)
    hits: list[dict[str, Any]] = []
    seen_values: set[tuple[str, str]] = set()

    # 1. Collect x86/x64 stack immediate writes: (code_off, base_tag, stack_disp, payload_bytes)
    x86_writes: list[tuple[int, str, int, bytes]] = []
    i = 0
    while i < n - 3:
        b0 = blob[i]
        if b0 == 0xC6:
            b1 = blob[i + 1]
            if b1 == 0x45 and i + 4 <= n:  # MOV byte [ebp/rbp + disp8], imm8
                disp = struct.unpack_from("<b", blob, i + 2)[0]
                imm = blob[i + 3 : i + 4]
                if _is_printable_ascii_byte(imm[0]) or imm[0] == 0:
                    x86_writes.append((i, "bp", disp, imm))
                    i += 4
                    continue
            elif b1 == 0x44 and i + 5 <= n and blob[i + 2] == 0x24:  # MOV byte [esp/rsp + disp8], imm8
                disp = struct.unpack_from("<b", blob, i + 3)[0]
                imm = blob[i + 4 : i + 5]
                if _is_printable_ascii_byte(imm[0]) or imm[0] == 0:
                    x86_writes.append((i, "sp", disp, imm))
                    i += 5
                    continue
            elif b1 == 0x85 and i + 7 <= n:  # MOV byte [ebp/rbp + disp32], imm8
                disp = struct.unpack_from("<i", blob, i + 2)[0]
                imm = blob[i + 6 : i + 7]
                if _is_printable_ascii_byte(imm[0]) or imm[0] == 0:
                    x86_writes.append((i, "bp", disp, imm))
                    i += 7
                    continue
        elif b0 == 0xC7:
            b1 = blob[i + 1]
            if b1 == 0x45 and i + 7 <= n:  # MOV dword [ebp/rbp + disp8], imm32
                disp = struct.unpack_from("<b", blob, i + 2)[0]
                imm = blob[i + 3 : i + 7]
                if _printable_ratio(imm.rstrip(b"\x00")) == 1.0 and imm.rstrip(b"\x00"):
                    x86_writes.append((i, "bp", disp, imm))
                    i += 7
                    continue
            elif b1 == 0x44 and i + 8 <= n and blob[i + 2] == 0x24:  # MOV dword [esp/rsp + disp8], imm32
                disp = struct.unpack_from("<b", blob, i + 3)[0]
                imm = blob[i + 4 : i + 8]
                if _printable_ratio(imm.rstrip(b"\x00")) == 1.0 and imm.rstrip(b"\x00"):
                    x86_writes.append((i, "sp", disp, imm))
                    i += 8
                    continue
            elif b1 == 0x85 and i + 10 <= n:  # MOV dword [ebp/rbp + disp32], imm32
                disp = struct.unpack_from("<i", blob, i + 2)[0]
                imm = blob[i + 6 : i + 10]
                if _printable_ratio(imm.rstrip(b"\x00")) == 1.0 and imm.rstrip(b"\x00"):
                    x86_writes.append((i, "bp", disp, imm))
                    i += 10
                    continue
        elif b0 == 0x48 and i + 10 <= n and 0xB8 <= blob[i + 1] <= 0xBF:  # x64 MOVABS r64, imm64
            imm = blob[i + 2 : i + 10]
            trimmed = imm.rstrip(b"\x00")
            if len(trimmed) >= max(5, min_len) and all(0x20 <= c <= 0x7E for c in trimmed):
                val = trimmed.decode("ascii")
                key = ("x64_movabs", val)
                if key not in seen_values and len(hits) < max_hits:
                    seen_values.add(key)
                    hits.append(
                        {
                            "arch": "x86_64",
                            "method": "movabs_imm64",
                            "offset": hex(i),
                            "value": val,
                            "instruction_count": 1,
                            "tags": _classify_unmasked_tags(val),
                        }
                    )
                i += 10
                continue
        i += 1

    # Cluster nearby x86 stack writes into contiguous stack buffers
    def _flush_cluster(cluster: list[tuple[int, str, int, bytes]]) -> None:
        if len(cluster) < 2 or len(hits) >= max_hits:
            return
        by_disp: dict[int, int] = {}
        for _, _, disp, payload in cluster:
            for k, byte_val in enumerate(payload):
                by_disp[disp + k] = byte_val
        if not by_disp:
            return
        # Extract longest contiguous printable ASCII run ordered by stack displacement
        sorted_disps = sorted(by_disp.keys())
        cur_bytes = bytearray()
        prev_d: int | None = None
        for d in sorted_disps:
            bv = by_disp[d]
            if prev_d is not None and d != prev_d + 1:
                _emit_run(cluster[0][0], cluster[0][1], bytes(cur_bytes), len(cluster))
                cur_bytes.clear()
            if bv == 0:
                _emit_run(cluster[0][0], cluster[0][1], bytes(cur_bytes), len(cluster))
                cur_bytes.clear()
                prev_d = None
                continue
            if 0x20 <= bv <= 0x7E:
                cur_bytes.append(bv)
                prev_d = d
            else:
                _emit_run(cluster[0][0], cluster[0][1], bytes(cur_bytes), len(cluster))
                cur_bytes.clear()
                prev_d = None
        _emit_run(cluster[0][0], cluster[0][1], bytes(cur_bytes), len(cluster))

    def _emit_run(off: int, base_tag: str, raw_run: bytes, insn_cnt: int) -> None:
        if len(raw_run) < min_len or len(hits) >= max_hits:
            return
        val = raw_run.decode("ascii", errors="ignore")
        # Require at least some alphanumeric content to reject instruction padding noise
        if sum(1 for c in val if c.isalnum()) < max(3, len(val) // 2):
            return
        k = (hex(off), val)
        if k not in seen_values:
            seen_values.add(k)
            hits.append(
                {
                    "arch": "x86/x64",
                    "method": f"stack_mov_{base_tag}",
                    "offset": hex(off),
                    "value": val[:200],
                    "instruction_count": insn_cnt,
                    "tags": _classify_unmasked_tags(val),
                }
            )

    cur_cluster: list[tuple[int, str, int, bytes]] = []
    for w in x86_writes:
        if cur_cluster and (w[0] - cur_cluster[-1][0] > 24 or w[1] != cur_cluster[-1][1]):
            _flush_cluster(cur_cluster)
            cur_cluster = [w]
        else:
            cur_cluster.append(w)
    _flush_cluster(cur_cluster)

    # 2. ARM Thumb stack-string pattern: consecutive MOVS Rd, #imm8 (0x2000..0x27FF) + STRB Rd, [Rn, #imm5] (0x7000..0x77FF)
    thumb_writes: list[tuple[int, int, int, int]] = []  # (off, rn, slot, byte_val)
    pos = 0
    while pos + 4 <= n:
        hw1, hw2 = struct.unpack_from("<HH", blob, pos)
        if (hw1 & 0xF800) == 0x2000 and (hw2 & 0xF800) == 0x7000:
            rd = (hw1 >> 8) & 0x7
            imm8 = hw1 & 0xFF
            rt = hw2 & 0x7
            rn = (hw2 >> 3) & 0x7
            slot = (hw2 >> 6) & 0x1F
            if rd == rt and (0x20 <= imm8 <= 0x7E or imm8 == 0):
                thumb_writes.append((pos, rn, slot, imm8))
                pos += 4
                continue
        pos += 2

    def _flush_thumb(tcluster: list[tuple[int, int, int, int]]) -> None:
        if len(tcluster) < min_len or len(hits) >= max_hits:
            return
        slots = {slot: bv for _, _, slot, bv in tcluster}
        ordered = bytearray()
        prev_s: int | None = None
        for s in sorted(slots.keys()):
            bv = slots[s]
            if prev_s is not None and s != prev_s + 1:
                break
            if bv == 0:
                break
            ordered.append(bv)
            prev_s = s
        if len(ordered) >= min_len:
            val = ordered.decode("ascii", errors="ignore")
            k = (hex(tcluster[0][0]), val)
            if k not in seen_values:
                seen_values.add(k)
                hits.append(
                    {
                        "arch": "ARM Thumb",
                        "method": "thumb_movs_strb",
                        "offset": hex(tcluster[0][0]),
                        "value": val[:200],
                        "instruction_count": len(tcluster) * 2,
                        "tags": _classify_unmasked_tags(val),
                    }
                )

    t_cur: list[tuple[int, int, int, int]] = []
    for tw in thumb_writes:
        if t_cur and (tw[0] - t_cur[-1][0] > 16 or tw[1] != t_cur[-1][1]):
            _flush_thumb(t_cur)
            t_cur = [tw]
        else:
            t_cur.append(tw)
    _flush_thumb(t_cur)

    hits.sort(key=lambda h: int(h["offset"], 16))
    return hits[:max_hits]


def extract_encoded_payloads(
    data: bytes,
    *,
    extract_dir: str | Path | None = None,
    max_hits: int = 40,
    max_decompressed_bytes: int = 256 * 1024,
) -> list[dict[str, Any]]:
    """Decode embedded Base64, Hex-ASCII strings, and bomb-protected Zlib/Gzip streams."""
    blob = data[: min(len(data), 4 * 1024 * 1024)]
    payloads: list[dict[str, Any]] = []
    seen_digests: set[str] = set()
    out_root = Path(extract_dir).resolve() if extract_dir is not None else None
    if out_root is not None:
        out_root.mkdir(parents=True, exist_ok=True)

    def _maybe_write(kind: str, off: int, raw: bytes) -> str | None:
        if out_root is None:
            return None
        fname = f"unmasked_0x{off:08x}_{kind}.bin"
        dst = (out_root / fname).resolve()
        if not dst.is_relative_to(out_root):
            return None
        dst.write_bytes(raw)
        return str(dst)

    def _looks_like_real_base64(token: bytes, decoded: bytes) -> bool:
        if len(decoded) < 8:
            return False
        # Suppress false positives on plain CamelCase identifiers (no padding, no digits/+/)
        has_b64_signal = b"=" in token or b"+" in token or b"/" in token or any(48 <= c <= 57 for c in token)
        if not has_b64_signal and len(token) < 28:
            return False
        ratio = _printable_ratio(decoded)
        magic_ok = decoded.startswith((b"MZ", b"\x7fELF", b"\x1f\x8b\x08", b"PK\x03\x04", b"{", b"[", b"-----BEGIN"))
        return ratio >= 0.88 or magic_ok

    # 1. Base64 candidates
    for m in _BASE64_CAND_RE.finditer(blob):
        if len(payloads) >= max_hits:
            break
        tok = m.group(0)
        if len(tok) % 4 != 0 or len(tok) > 4096:
            continue
        try:
            decoded = base64.b64decode(tok, validate=True)
        except Exception:
            continue
        if not _looks_like_real_base64(tok, decoded):
            continue
        digest = hashlib.sha256(decoded).hexdigest()
        if digest in seen_digests:
            continue
        seen_digests.add(digest)
        preview = decoded[:240].decode("utf-8", errors="replace") if _printable_ratio(decoded) >= 0.8 else decoded[:32].hex()
        rec: dict[str, Any] = {
            "encoding": "base64",
            "offset": hex(m.start()),
            "encoded_length": len(tok),
            "decoded_length": len(decoded),
            "sha256": digest,
            "preview": preview,
            "tags": _classify_unmasked_tags(preview),
        }
        written = _maybe_write("base64", m.start(), decoded)
        if written:
            rec["extracted_file"] = written
        payloads.append(rec)

    # 2. Hex-encoded ASCII payloads
    for m in _HEX_CAND_RE.finditer(blob):
        if len(payloads) >= max_hits:
            break
        tok = m.group(0)
        # Skip pure decimal strings or uniform byte runs
        if tok.isdigit() or len(set(tok.lower())) <= 2:
            continue
        try:
            decoded = bytes.fromhex(tok.decode("ascii"))
        except ValueError:
            continue
        if len(decoded) < 8 or _printable_ratio(decoded) < 0.92:
            continue
        # Require meaningful alphanumeric signal
        if sum(1 for b in decoded if (48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122)) < len(decoded) // 2:
            continue
        digest = hashlib.sha256(decoded).hexdigest()
        if digest in seen_digests:
            continue
        seen_digests.add(digest)
        preview = decoded[:240].decode("ascii", errors="replace")
        rec = {
            "encoding": "hex_ascii",
            "offset": hex(m.start()),
            "encoded_length": len(tok),
            "decoded_length": len(decoded),
            "sha256": digest,
            "preview": preview,
            "tags": _classify_unmasked_tags(preview),
        }
        written = _maybe_write("hex", m.start(), decoded)
        if written:
            rec["extracted_file"] = written
        payloads.append(rec)

    # 3. Embedded GZIP & ZLIB streams (with strict bomb-protection cap)
    stream_specs = [
        ("gzip", b"\x1f\x8b\x08", 16 + zlib.MAX_WBITS),
        ("zlib", b"\x78\x9c", zlib.MAX_WBITS),
        ("zlib", b"\x78\xda", zlib.MAX_WBITS),
        ("zlib", b"\x78\x01", zlib.MAX_WBITS),
    ]
    for kind, magic, wbits in stream_specs:
        pos = 0
        found_this_magic = 0
        while len(payloads) < max_hits and found_this_magic < 8:
            idx = blob.find(magic, pos)
            if idx == -1:
                break
            pos = idx + len(magic)
            if kind == "zlib":
                if idx + 6 > len(blob):
                    continue
                cmf, flg = blob[idx], blob[idx + 1]
                if ((cmf << 8) | flg) % 31 != 0:
                    continue
            try:
                dec = zlib.decompressobj(wbits)
                out = dec.decompress(blob[idx : idx + min(len(blob) - idx, max_decompressed_bytes)], max_decompressed_bytes + 1)
                truncated = len(out) > max_decompressed_bytes
                if truncated:
                    out = out[:max_decompressed_bytes]
                if len(out) < 4:
                    continue
            except zlib.error:
                continue
            digest = hashlib.sha256(out).hexdigest()
            if digest in seen_digests:
                continue
            seen_digests.add(digest)
            found_this_magic += 1
            preview = out[:240].decode("utf-8", errors="replace") if _printable_ratio(out[:256]) >= 0.75 else out[:32].hex()
            rec = {
                "encoding": kind,
                "offset": hex(idx),
                "decoded_length": len(out),
                "truncated_at_cap": truncated,
                "sha256": digest,
                "preview": preview,
                "tags": _classify_unmasked_tags(preview),
            }
            written = _maybe_write(kind, idx, out)
            if written:
                rec["extracted_file"] = written
            payloads.append(rec)

    payloads.sort(key=lambda x: int(x["offset"], 16))
    return payloads[:max_hits]


def deobfuscate_artifact(
    path: str | Path,
    *,
    cribs: list[str] | None = None,
    xor_key_hex: str | None = None,
    max_hits: int = 60,
    extract_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run full zero-dependency deobfuscation & crypto-artifact scan on a binary or firmware file."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Artifact not found: {p}")

    data = p.read_bytes()
    custom_cribs = [c.encode("ascii", errors="ignore") for c in (cribs or []) if len(c.strip()) >= 4]
    single_cribs = custom_cribs + list(DEFAULT_SINGLE_XOR_CRIBS) if custom_cribs else list(DEFAULT_SINGLE_XOR_CRIBS)
    rolling_cribs = [c for c in custom_cribs if len(c) >= 6] + list(DEFAULT_ROLLING_XOR_CRIBS)

    cap = max(1, min(200, int(max_hits)))
    single_xor = scan_single_byte_xor(data, cribs=single_cribs, max_hits=cap)
    rolling_xor = scan_rolling_xor(data, cribs=rolling_cribs, max_hits=max(10, cap // 2))
    explicit_xor: list[dict[str, Any]] = []
    if xor_key_hex:
        clean_hex = re.sub(r"[^0-9a-fA-F]", "", xor_key_hex.replace("0x", "").replace("0X", ""))
        if not clean_hex or len(clean_hex) % 2 != 0:
            raise ValueError(f"Invalid --xor-key hex string: {xor_key_hex!r}")
        explicit_xor = scan_explicit_xor_key(data, bytes.fromhex(clean_hex), max_hits=cap)

    stack_strings = reconstruct_stack_strings(data, max_hits=cap)
    encoded_payloads = extract_encoded_payloads(data, extract_dir=extract_dir, max_hits=cap)
    crypto_artifacts = scan_crypto_artifacts(data)

    # Flat index of all unmasked plaintext strings for downstream verification & reporting
    unmasked_strings: list[str] = []
    for item in single_xor + rolling_xor + explicit_xor:
        unmasked_strings.append(str(item["decoded"]))
    for item in stack_strings:
        unmasked_strings.append(str(item["value"]))
    for item in encoded_payloads:
        unmasked_strings.append(str(item["preview"]))

    return {
        "target": str(p),
        "size_bytes": len(data),
        "hashes": compute_hashes(data),
        "summary": {
            "single_byte_xor_hits": len(single_xor),
            "rolling_xor_hits": len(rolling_xor),
            "explicit_xor_hits": len(explicit_xor),
            "stack_string_hits": len(stack_strings),
            "encoded_payload_hits": len(encoded_payloads),
            "crypto_artifact_hits": len(crypto_artifacts),
            "total_unmasked_findings": (
                len(single_xor)
                + len(rolling_xor)
                + len(explicit_xor)
                + len(stack_strings)
                + len(encoded_payloads)
                + len(crypto_artifacts)
            ),
        },
        "xor_single_byte": single_xor,
        "xor_rolling": rolling_xor,
        "xor_explicit": explicit_xor,
        "stack_strings": stack_strings,
        "encoded_payloads": encoded_payloads,
        "crypto_artifacts": crypto_artifacts,
        "unmasked_preview_count": len(unmasked_strings),
    }
