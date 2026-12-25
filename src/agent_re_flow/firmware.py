"""Embedded MCU & IoT Firmware Reverse-Engineering Engine.

Pure-Python deterministic analyzer supporting:
  - Intel HEX (.hex) and UF2 (.uf2) decoding to linear flash images
  - ARM Cortex-M Vector Table detection (Initial MSP, Reset_Handler, Thumb verification, NVIC slots)
  - ESP-IDF Application Image Header (0xE9) & Partition Table (0xAA 0x50) decoding
  - Binwalk-style embedded signature carving (SquashFS, JFFS2, U-Boot uImage, DTB/FDT, GZIP, LZMA, XZ, ZIP, ELF, PEM, SQLite)
  - Sliding-window Shannon entropy profile (detects encrypted/compressed vs code vs erased 0xFF/0x00 regions)
  - STM32 / ESP32 / nRF52 / RP2040 peripheral MMIO base address heuristics
  - Export of `re_hardware_hints.json` for `agent-mcu-flow` & `agent-eda-flow` cross-suite handoff
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import compute_hashes, shannon_entropy

# Binwalk-inspired embedded signatures (clean-room deterministic byte magic table)
EMBEDDED_SIGNATURES: list[tuple[str, str, bytes]] = [
    ("SQUASHFS_LE", "SquashFS filesystem (little-endian)", b"hsqs"),
    ("SQUASHFS_BE", "SquashFS filesystem (big-endian)", b"sqsh"),
    ("UBI_EC", "UBI erase counter header", b"UBI#"),
    ("UBOOT_UIMAGE", "U-Boot legacy uImage header", b"\x27\x05\x19\x56"),
    ("FDT_DTB", "Flattened Device Tree (DTB)", b"\xd0\x0d\xfe\xed"),
    ("GZIP", "GZIP compressed stream", b"\x1f\x8b\x08"),
    ("XZ", "XZ compressed stream", b"\xfd7zXZ\x00"),
    ("ZSTD", "Zstandard compressed frame", b"\x28\xb5\x2f\xfd"),
    ("LZ4", "LZ4 frame", b"\x04\x22\x4d\x18"),
    ("ZIP_PK", "ZIP / JAR / APK container", b"PK\x03\x04"),
    ("ELF_EMBEDDED", "Embedded ELF executable/module", b"\x7fELF"),
    ("SQLITE3", "SQLite 3 database header", b"SQLite format 3\x00"),
    ("PEM_CERT", "PEM X.509 certificate", b"-----BEGIN CERTIFICATE-----"),
    ("PEM_PRIVKEY", "PEM private key material", b"-----BEGIN PRIVATE KEY-----"),
    ("PEM_RSA_PRIVKEY", "PEM RSA private key material", b"-----BEGIN RSA PRIVATE KEY-----"),
    ("ESP_PARTITION_MAGIC", "ESP-IDF partition table entry magic", b"\xaa\x50"),
]

# Known MCU peripheral MMIO base ranges for heuristic architecture & peripheral recovery
MCU_MMIO_HINTS: list[tuple[str, int, int, str]] = [
    ("STM32_APB1", 0x40000000, 0x4000FFFF, "STM32 APB1 (TIM2-7/USART2-5/I2C1-3/CAN/SPI2-3)"),
    ("STM32_APB2", 0x40010000, 0x4001FFFF, "STM32 APB2 (TIM1/USART1/SPI1/ADC/EXTI)"),
    ("STM32_AHB1_GPIO", 0x40020000, 0x4002FFFF, "STM32 AHB1 (GPIOA-K/RCC/CRC/DMA1-2/FLASH)"),
    ("STM32_USB_OTG", 0x50000000, 0x5003FFFF, "STM32 USB OTG FS"),
    ("CORTEX_M_SCS", 0xE000E000, 0xE000EFFF, "ARM Cortex-M SysTick / NVIC / SCB"),
    ("ESP32_PERIPH", 0x3FF40000, 0x3FF7FFFF, "ESP32 DPORT / UART / SPI / GPIO / I2C"),
    ("ESP32S3_PERIPH", 0x60000000, 0x600DFFFF, "ESP32-S3/C3/C6 peripheral bus (UART/GPIO/SPI/TIMG)"),
    ("RP2040_PERIPH", 0x40000000, 0x4006FFFF, "RP2040 APB peripherals (if paired with 0xD0000000 SIO)"),
    ("RP2040_SIO", 0xD0000000, 0xD0000180, "RP2040 Single-Cycle IO (SIO GPIO/FIFO)"),
    ("NRF52_GPIO", 0x50000000, 0x50000FFF, "Nordic nRF52 GPIO P0/P1"),
]

ESP_CHIP_IDS: dict[int, str] = {
    0x0000: "ESP32",
    0x0002: "ESP32-S2",
    0x0005: "ESP32-C3",
    0x0009: "ESP32-S3",
    0x000C: "ESP32-C2",
    0x000D: "ESP32-C6",
    0x0010: "ESP32-H2",
    0x0012: "ESP32-P4",
}

ESP_PART_TYPES: dict[int, str] = {
    0x00: "app",
    0x01: "data",
}

ESP_DATA_SUBTYPES: dict[int, str] = {
    0x00: "ota",
    0x01: "phy",
    0x02: "nvs",
    0x03: "coredump",
    0x04: "nvs_keys",
    0x05: "efuse",
    0x80: "esphttpd",
    0x81: "fat",
    0x82: "spiffs",
    0x83: "littlefs",
}


def decode_intel_hex(text: str) -> tuple[bytes, int]:
    """Decode Intel HEX text into a contiguous binary image and its base load address."""
    segments: dict[int, int] = {}
    upper = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith(":"):
            continue
        rec = bytes.fromhex(line[1:])
        if len(rec) < 5:
            continue
        byte_count = rec[0]
        addr = (rec[1] << 8) | rec[2]
        rec_type = rec[3]
        payload = rec[4 : 4 + byte_count]
        if rec_type == 0x00:  # Data
            base = upper + addr
            for i, b in enumerate(payload):
                segments[base + i] = b
        elif rec_type == 0x01:  # EOF
            break
        elif rec_type == 0x02 and len(payload) == 2:
            upper = ((payload[0] << 8) | payload[1]) << 4
        elif rec_type == 0x04 and len(payload) == 2:
            upper = ((payload[0] << 8) | payload[1]) << 16

    if not segments:
        return b"", 0
    min_addr = min(segments)
    max_addr = max(segments)
    span = min(max_addr - min_addr + 1, 16 * 1024 * 1024)
    buf = bytearray(b"\xff" * span)
    for addr, val in segments.items():
        idx = addr - min_addr
        if 0 <= idx < span:
            buf[idx] = val
    return bytes(buf), min_addr


def decode_uf2(data: bytes) -> tuple[bytes, int, dict[str, Any]]:
    """Decode Microsoft UF2 firmware container into a contiguous image and metadata."""
    blocks: dict[int, bytes] = {}
    family_ids: set[int] = set()
    for off in range(0, len(data) - 511, 512):
        magic0, magic1, flags, target_addr, payload_size, _, _, family_id = struct.unpack_from(
            "<IIIIIIII", data, off
        )
        magic_end = struct.unpack_from("<I", data, off + 508)[0]
        if magic0 == 0x0A324655 and magic1 == 0x9E5D5157 and magic_end == 0x0AB16F30:
            if flags & 0x00002000:
                family_ids.add(family_id)
            blocks[target_addr] = data[off + 32 : off + 32 + min(payload_size, 476)]

    if not blocks:
        return b"", 0, {"valid": False}
    min_addr = min(blocks)
    max_addr = max(a + len(b) for a, b in blocks.items())
    span = min(max_addr - min_addr, 16 * 1024 * 1024)
    buf = bytearray(b"\xff" * span)
    for addr, chunk in blocks.items():
        rel = addr - min_addr
        if 0 <= rel < span:
            end = min(span, rel + len(chunk))
            buf[rel:end] = chunk[: end - rel]
    return bytes(buf), min_addr, {
        "valid": True,
        "block_count": len(blocks),
        "family_ids": [hex(fid) for fid in sorted(family_ids)],
    }


def detect_cortex_m_vector_table(data: bytes, base_address: int | None = None) -> dict[str, Any]:
    """Detect an ARM Cortex-M vector table at offset 0 (or aligned flash offsets)."""
    if len(data) < 64:
        return {"detected": False}

    def _check_at(offset: int) -> dict[str, Any] | None:
        if offset + 64 > len(data):
            return None
        words = struct.unpack_from("<16I", data, offset)
        msp = words[0]
        reset = words[1]
        # Initial SP typically in SRAM (0x20000000..0x24100000 or 0x10000000..0x10040000 CCM) and 4-byte aligned
        sp_in_sram = (0x20000000 <= msp <= 0x24100000) or (0x10000000 <= msp <= 0x10040000)
        if not sp_in_sram or (msp & 0x3) != 0:
            return None
        # Reset_Handler must be odd (Thumb bit=1) and in plausible flash/RAM code range
        if (reset & 0x1) != 1 or reset == 0xFFFFFFFF:
            return None
        flash_base_guess = base_address if base_address is not None else (reset & 0xFFFF0000)
        if not (0x00000000 <= flash_base_guess <= 0x24000000):
            return None
        # Check consistency of core exception vectors (NMI, HardFault, SVCall, PendSV, SysTick)
        valid_handlers = 0
        non_zero_vectors = 0
        for idx in (1, 2, 3, 4, 5, 6, 11, 14, 15):
            v = words[idx]
            if v == 0:
                continue
            non_zero_vectors += 1
            if (v & 0x1) == 1 and abs((v & ~1) - (reset & ~1)) < 0x400000:
                valid_handlers += 1
        if non_zero_vectors < 3 or valid_handlers < 3:
            return None
        return {
            "detected": True,
            "table_offset": hex(offset),
            "estimated_flash_base": hex(flash_base_guess),
            "initial_msp": hex(msp),
            "reset_handler": hex(reset),
            "nmi_handler": hex(words[2]),
            "hardfault_handler": hex(words[3]),
            "svcall_handler": hex(words[11]),
            "pendsv_handler": hex(words[14]),
            "systick_handler": hex(words[15]),
            "valid_thumb_handlers": valid_handlers,
            "checked_non_zero_vectors": non_zero_vectors,
        }

    # Check offset 0 first, then common bootloader offsets (4K, 16K, 32K, 64K)
    for off in (0, 0x1000, 0x4000, 0x8000, 0x10000):
        res = _check_at(off)
        if res is not None:
            return res
    return {"detected": False}


def detect_esp_idf_image(data: bytes) -> dict[str, Any]:
    """Detect ESP-IDF application image header (magic 0xE9) and partition tables (0xAA 0x50)."""
    app_header: dict[str, Any] = {"detected": False}
    if len(data) >= 24 and data[0] == 0xE9:
        magic, seg_count, spi_mode, spi_speed_size, entry_addr = struct.unpack_from("<BBBBI", data, 0)
        chip_id = struct.unpack_from("<H", data, 12)[0]
        if 1 <= seg_count <= 16 and spi_mode <= 5:
            app_header = {
                "detected": True,
                "magic": hex(magic),
                "segment_count": seg_count,
                "spi_mode": spi_mode,
                "spi_speed_size_raw": hex(spi_speed_size),
                "entry_point": hex(entry_addr),
                "chip_id": hex(chip_id),
                "chip_name": ESP_CHIP_IDS.get(chip_id, f"unknown(0x{chip_id:04x})"),
            }

    # Scan for ESP-IDF partition table entries (32 bytes each, starting with 0xAA 0x50)
    partitions: list[dict[str, Any]] = []
    pos = 0
    while len(partitions) < 32:
        idx = data.find(b"\xaa\x50", pos)
        if idx == -1 or idx + 32 > len(data):
            break
        ptype = data[idx + 2]
        subtype = data[idx + 3]
        p_off, p_size = struct.unpack_from("<II", data, idx + 4)
        label_bytes = data[idx + 12 : idx + 28]
        label = label_bytes.split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        flags = struct.unpack_from("<I", data, idx + 28)[0]
        if ptype in (0x00, 0x01) and label and all(32 <= ord(c) < 127 for c in label) and p_size > 0:
            partitions.append(
                {
                    "table_offset": hex(idx),
                    "name": label,
                    "type": ESP_PART_TYPES.get(ptype, hex(ptype)),
                    "subtype": ESP_DATA_SUBTYPES.get(subtype, hex(subtype)) if ptype == 0x01 else hex(subtype),
                    "flash_offset": hex(p_off),
                    "size_bytes": p_size,
                    "encrypted": bool(flags & 0x1),
                }
            )
            pos = idx + 32
        else:
            pos = idx + 2

    return {
        "app_header": app_header,
        "partition_table_detected": len(partitions) > 0,
        "partitions": partitions,
    }


def scan_embedded_signatures(data: bytes, max_hits_per_type: int = 8) -> list[dict[str, Any]]:
    """Binwalk-style deterministic signature scanner across raw firmware images."""
    hits: list[dict[str, Any]] = []
    for sig_id, desc, magic in EMBEDDED_SIGNATURES:
        pos = 0
        count = 0
        while count < max_hits_per_type:
            idx = data.find(magic, pos)
            if idx == -1:
                break
            # Avoid trivial false positives for 2-byte ESP partition magic unless valid entry
            if sig_id == "ESP_PARTITION_MAGIC":
                if idx + 32 > len(data) or data[idx + 2] not in (0x00, 0x01):
                    pos = idx + 2
                    continue
                lbl = data[idx + 12 : idx + 28].split(b"\x00", 1)[0]
                if not lbl or not all(32 <= b < 127 for b in lbl):
                    pos = idx + 2
                    continue
            hits.append(
                {
                    "offset": idx,
                    "offset_hex": hex(idx),
                    "signature": sig_id,
                    "description": desc,
                }
            )
            count += 1
            pos = idx + max(4, len(magic))
    hits.sort(key=lambda x: x["offset"])
    return hits


def compute_entropy_profile(data: bytes, block_size: int = 1024, max_blocks: int = 128) -> list[dict[str, Any]]:
    """Compute sliding/chunked Shannon entropy across a firmware image for visual & structural analysis."""
    if not data:
        return []
    eff_block = max(block_size, (len(data) + max_blocks - 1) // max_blocks)
    profile: list[dict[str, Any]] = []
    for off in range(0, len(data), eff_block):
        chunk = data[off : off + eff_block]
        ent = shannon_entropy(chunk)
        if all(b == 0xFF for b in chunk) or all(b == 0x00 for b in chunk):
            classification = "erased_or_zero_padding"
        elif ent >= 7.3:
            classification = "compressed_or_encrypted"
        elif ent >= 4.2:
            classification = "code_or_structured_data"
        else:
            classification = "sparse_or_strings"
        profile.append(
            {
                "offset": off,
                "offset_hex": hex(off),
                "size": len(chunk),
                "entropy": ent,
                "classification": classification,
            }
        )
    return profile


def scan_mmio_literal_hints(data: bytes) -> list[dict[str, Any]]:
    """Scan aligned 32-bit little-endian literal pools for MCU peripheral MMIO base addresses."""
    hits: dict[str, set[str]] = {}
    limit = min(len(data) - 3, 2 * 1024 * 1024)
    for off in range(0, limit, 4):
        val = struct.unpack_from("<I", data, off)[0]
        if (val & 0x00000003) != 0:
            continue
        for name, lo, hi, _ in MCU_MMIO_HINTS:
            if lo <= val <= hi:
                hits.setdefault(name, set()).add(hex(val))
    desc_map = {n: d for n, _, _, d in MCU_MMIO_HINTS}
    result: list[dict[str, Any]] = []
    for name, addrs in sorted(hits.items()):
        result.append(
            {
                "peripheral_domain": name,
                "description": desc_map[name],
                "unique_addresses": len(addrs),
                "sample_addresses": sorted(addrs)[:12],
            }
        )
    return result


def analyze_firmware(
    path: str | Path,
    *,
    base_address: int | None = None,
    export_mcu_hints_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run full embedded MCU / IoT firmware static analysis."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Firmware not found: {p}")

    raw = p.read_bytes()
    ext = p.suffix.lower()
    container_format = "raw_bin"
    load_base = base_address
    uf2_meta: dict[str, Any] | None = None

    if ext == ".hex" or raw.lstrip().startswith(b":"):
        image, hex_base = decode_intel_hex(raw.decode("ascii", errors="ignore"))
        if image:
            container_format = "intel_hex"
            load_base = load_base if load_base is not None else hex_base
        else:
            image = raw
    elif len(raw) >= 512 and raw[:8] == b"UF2\nWQ]\x9e":
        image, uf2_base, uf2_meta = decode_uf2(raw)
        if image:
            container_format = "uf2"
            load_base = load_base if load_base is not None else uf2_base
        else:
            image = raw
    else:
        image = raw

    cortex_m = detect_cortex_m_vector_table(image, base_address=load_base)
    esp_idf = detect_esp_idf_image(image)
    signatures = scan_embedded_signatures(image)
    entropy_profile = compute_entropy_profile(image)
    mmio_hints = scan_mmio_literal_hints(image)

    inferred_arch = "unknown"
    if cortex_m.get("detected"):
        inferred_arch = "ARM Cortex-M (Thumb)"
    elif esp_idf["app_header"].get("detected"):
        inferred_arch = f"Espressif {esp_idf['app_header']['chip_name']}"
    elif any(s["signature"] == "ELF_EMBEDDED" for s in signatures):
        inferred_arch = "Embedded Linux / RTOS with ELF payload"

    report: dict[str, Any] = {
        "target": str(p),
        "container_format": container_format,
        "raw_size_bytes": len(raw),
        "decoded_image_bytes": len(image),
        "hashes": compute_hashes(raw),
        "overall_entropy": shannon_entropy(image),
        "inferred_architecture": inferred_arch,
        "load_base": hex(load_base) if load_base is not None else cortex_m.get("estimated_flash_base"),
        "uf2": uf2_meta,
        "cortex_m_vector_table": cortex_m,
        "esp_idf": esp_idf,
        "embedded_signatures": signatures,
        "signature_count": len(signatures),
        "mmio_peripheral_hints": mmio_hints,
        "entropy_profile": entropy_profile,
        "high_entropy_blocks": sum(1 for b in entropy_profile if b["classification"] == "compressed_or_encrypted"),
    }

    if export_mcu_hints_path is not None:
        out_p = Path(export_mcu_hints_path).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        mcu_hints_payload = {
            "schema": "agent-re-flow/mcu-hints/v1",
            "compatible_with": ["agent-mcu-flow", "agent-eda-flow"],
            "source_firmware": p.name,
            "sha256": report["hashes"]["sha256"],
            "inferred_architecture": inferred_arch,
            "flash_base": report["load_base"],
            "cortex_m_vector_table": cortex_m,
            "esp_idf": esp_idf,
            "mmio_peripheral_hints": mmio_hints,
        }
        out_p.write_text(json.dumps(mcu_hints_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        report["exported_mcu_hints"] = str(out_p)

    return report
