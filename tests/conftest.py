"""Deterministic binary/firmware/archive/protocol fixture builders for agent-re-flow tests."""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

import pytest

from agent_re_flow.protocol import crc16_modbus, crc16_xmodem
from agent_re_flow.strings_crypto import AES_SBOX_PREFIX, CHACHA20_SIGMA, SHA256_K_LE


def build_synthetic_pe64(path: Path) -> Path:
    """Build a valid PE32+ executable with .text/.rdata sections, Import Directory, and RSDS PDB leak."""
    buf = bytearray(0x1000)
    # DOS header
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    # PE signature + COFF
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    coff = e_lfanew + 4
    # Machine=AMD64, Sections=2, Time=0x67000000, OptSize=0xF0, Chars=0x22
    struct.pack_into("<HHIIIHH", buf, coff, 0x8664, 2, 0x67000000, 0, 0, 0xF0, 0x0022)
    opt = coff + 20
    # PE32+ magic, EntryPoint=0x1000, ImageBase=0x140000000, Subsystem=3 (CUI), DllChars=0x0140 (ASLR+DEP), NumRvas=16
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<I", buf, opt + 16, 0x1000)
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    struct.pack_into("<HH", buf, opt + 68, 3, 0x0140)
    struct.pack_into("<I", buf, opt + 108, 16)
    # DataDirectory[1] (Import) -> RVA 0x2000, Size 0x40
    struct.pack_into("<II", buf, opt + 112 + 8, 0x2000, 0x40)

    sec = opt + 0xF0
    # Section 0: .text (VA=0x1000, RawOff=0x400, RawSize=0x400, RX)
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x400, 0x1000, 0x400, 0x400, 0, 0, 0, 0, 0x60000020)
    # Section 1: .rdata (VA=0x2000, RawOff=0x800, RawSize=0x800, R)
    sec1 = sec + 40
    buf[sec1 : sec1 + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec1 + 8, 0x800, 0x2000, 0x800, 0x800, 0, 0, 0, 0, 0x40000040)

    # .text payload: AES S-box + SHA256 K + ChaCha20
    buf[0x400 : 0x400 + len(AES_SBOX_PREFIX)] = AES_SBOX_PREFIX
    buf[0x440 : 0x440 + len(SHA256_K_LE)] = SHA256_K_LE
    buf[0x480 : 0x480 + len(CHACHA20_SIGMA)] = CHACHA20_SIGMA

    # .rdata @ 0x800 (RVA 0x2000): Import descriptor for KERNEL32.dll -> CreateFileW
    # Descriptor at RVA 0x2000 (off 0x800): OrigFirstThunk=0x2040, Name=0x2060, FirstThunk=0x2040
    struct.pack_into("<IIIII", buf, 0x800, 0x2040, 0, 0, 0x2060, 0x2040)
    # Thunk array at RVA 0x2040 (off 0x840): points to Hint/Name at RVA 0x2080
    struct.pack_into("<QQ", buf, 0x840, 0x2080, 0)
    buf[0x860 : 0x860 + 13] = b"KERNEL32.dll\x00"
    struct.pack_into("<H", buf, 0x880, 0)
    buf[0x882 : 0x882 + 12] = b"CreateFileW\x00"

    # RSDS PDB path leak + IOC strings
    pdb_off = 0x900
    buf[pdb_off : pdb_off + 4] = b"RSDS"
    pdb_str = rb"C:\Users\dev\builds\secret_agent.pdb" + b"\x00"
    buf[pdb_off + 24 : pdb_off + 24 + len(pdb_str)] = pdb_str

    extra = (
        b"https://api.example.invalid/v1/auth\x00"
        b"wss://stream.example.invalid/telemetry\x00"
        b"AT+QMTOPEN=0,\"198.51.100.10\",1883\x00"
        b"api_key=sk-1234567890abcdefghijklmnop\x00"
    )
    buf[0xA00 : 0xA00 + len(extra)] = extra
    # Add a UTF-16LE string
    u16 = "DeviceTelemetrySync".encode("utf-16le") + b"\x00\x00"
    buf[0xC00 : 0xC00 + len(u16)] = u16

    path.write_bytes(bytes(buf))
    return path


def build_synthetic_elf64(path: Path) -> Path:
    """Build a valid ELF64 PIE/NX/RELRO binary with .symtab and .debug_info sections."""
    buf = bytearray(0x600)
    # ELF64 header
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    # e_type=ET_DYN(3), e_machine=EM_X86_64(62), e_version=1, e_entry=0x1000, e_phoff=64, e_shoff=0x200
    # e_phentsize=56, e_phnum=2, e_shentsize=64, e_shnum=4, e_shstrndx=3
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3,
        62,
        1,
        0x1000,
        64,
        0x200,
        0,
        64,
        56,
        2,
        64,
        4,
        3,
    )
    # Program header 0: PT_GNU_STACK (RW, non-exec -> NX=True)
    struct.pack_into("<IIQQQQQQ", buf, 64, 0x6474E551, 0x6, 0, 0, 0, 0, 0, 16)
    # Program header 1: PT_GNU_RELRO
    struct.pack_into("<IIQQQQQQ", buf, 64 + 56, 0x6474E552, 0x4, 0, 0, 0, 0, 0, 16)

    # Section string table at 0x400
    shstr = b"\x00.text\x00.symtab\x00.debug_info\x00.shstrtab\x00"
    buf[0x400 : 0x400 + len(shstr)] = shstr
    # Section 0: NULL
    # Section 1: .text (name_idx=1)
    struct.pack_into("<IIQQQQIIQQ", buf, 0x200 + 64, 1, 1, 0x6, 0x1000, 0x380, 0x40, 0, 0, 16, 0)
    # Section 2: .symtab (name_idx=7, type=2)
    struct.pack_into("<IIQQQQIIQQ", buf, 0x200 + 128, 7, 2, 0x0, 0, 0x3C0, 0x20, 0, 0, 8, 24)
    # Section 3: .shstrtab (name_idx=27, type=3)
    struct.pack_into("<IIQQQQIIQQ", buf, 0x200 + 192, 27, 3, 0x0, 0, 0x400, len(shstr), 0, 0, 1, 0)

    # Canary marker string
    canary = b"__stack_chk_fail\x00"
    buf[0x480 : 0x480 + len(canary)] = canary
    path.write_bytes(bytes(buf))
    return path


def build_synthetic_cortex_m_hex(path: Path) -> Path:
    """Build an Intel HEX image at 0x08000000 with ARM Cortex-M vectors, STM32 MMIO literals & GZIP signature."""
    img = bytearray(b"\xff" * 256)
    # Vector table: MSP=0x20020000, Reset=0x08000101, NMI=0x08000121, HardFault=0x08000141, SysTick=0x08000161
    vectors = [0] * 16
    vectors[0] = 0x20020000
    vectors[1] = 0x08000101
    vectors[2] = 0x08000121
    vectors[3] = 0x08000141
    vectors[11] = 0x08000151
    vectors[14] = 0x08000155
    vectors[15] = 0x08000161
    struct.pack_into("<16I", img, 0, *vectors)
    # Literal pool MMIO addresses (STM32 GPIOA 0x40020000, USART1 0x40011000, Cortex SCB 0xE000ED00)
    struct.pack_into("<3I", img, 0x60, 0x40020000, 0x40011000, 0xE000ED00)
    # Embedded GZIP header + firmware string
    img[0x80:0x83] = b"\x1f\x8b\x08"
    banner = b"STM32F407_MOTOR_CTRL_V2\x00"
    img[0xA0 : 0xA0 + len(banner)] = banner

    # Encode as Intel HEX (Extended Linear Address 0x0800)
    def _rec(rec_type: int, addr: int, data: bytes) -> str:
        raw = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rec_type]) + data
        ck = (-sum(raw)) & 0xFF
        return ":" + (raw + bytes([ck])).hex().upper()

    lines = [_rec(0x04, 0x0000, b"\x08\x00")]
    for off in range(0, len(img), 16):
        lines.append(_rec(0x00, off, bytes(img[off : off + 16])))
    lines.append(":00000001FF")
    path.write_text("\n".join(lines) + "\n", encoding="ascii")
    return path


def build_synthetic_esp_idf_bin(path: Path) -> Path:
    """Build a synthetic ESP32-S3 firmware image with 0xE9 app header and 0xAA50 partition table."""
    img = bytearray(b"\x00" * 512)
    # ESP-IDF app header: magic=0xE9, seg_count=4, spi_mode=2 (DIO), spi_speed_size=0x2F, entry=0x40374000, chip_id=0x0009 (ESP32-S3)
    struct.pack_into("<BBBBI", img, 0, 0xE9, 4, 2, 0x2F, 0x40374000)
    struct.pack_into("<H", img, 12, 0x0009)
    # Partition 0: nvs (data/0x02) at 0x9000, size 0x6000
    struct.pack_into("<2sBBII16sI", img, 0x100, b"\xaa\x50", 0x01, 0x02, 0x9000, 0x6000, b"nvs\x00".ljust(16, b"\x00"), 0)
    # Partition 1: factory (app/0x00) at 0x10000, size 0x100000
    struct.pack_into("<2sBBII16sI", img, 0x120, b"\xaa\x50", 0x00, 0x00, 0x10000, 0x100000, b"factory\x00".ljust(16, b"\x00"), 0)
    path.write_bytes(bytes(img))
    return path


def build_synthetic_asar(path: Path) -> Path:
    """Build a valid Electron ASAR archive containing main.js, preload.js, and main.js.map."""
    main_js = (
        b"const { ipcMain } = require('electron');\n"
        b"ipcMain.handle('vault:unlock', async () => fetch('https://api.app.invalid/v2/license'));\n"
        b"const hdr = {'X-Signature': 'demo', 'Authorization': 'Bearer abcdef1234567890'};\n"
        b"//\\x68\\x65\\x6c\\x6c\\x6f\n"
        b"//# sourceMappingURL=main.js.map\n"
    )
    source_map = b'{"version":3,"file":"main.js","sources":["src/main.ts"]}\n'
    header_obj = {
        "files": {
            "dist": {
                "files": {
                    "main.js": {"size": len(main_js), "offset": "0"},
                    "main.js.map": {"size": len(source_map), "offset": str(len(main_js))},
                }
            }
        }
    }
    header_json = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(header_json) % 4)) % 4
    padded_json = header_json + b"\x00" * pad
    # Pickle framing: [4, header_size, header_str_pickle_size, json_len]
    header_str_pickle_size = 4 + len(padded_json)
    header_size = 4 + header_str_pickle_size
    blob = struct.pack("<IIII", 4, header_size, header_str_pickle_size, len(header_json)) + padded_json + main_js + source_map
    path.write_bytes(blob)
    return path


def build_synthetic_apk(path: Path) -> Path:
    """Build a minimal synthetic APK ZIP container."""
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"binary-axml-placeholder")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
        zf.writestr("lib/arm64-v8a/libcrypto_engine.so", b"\x7fELF" + b"\x00" * 32)
        zf.writestr("META-INF/CERT.RSA", b"cert-placeholder")
    return path


def build_modbus_frames_file(path: Path) -> Path:
    """Build a 6-frame binary protocol capture with header 0xFE, counter, opcode, payload, and CRC-16/MODBUS LE."""
    lines = ["# synthetic industrial RS-485/USB telemetry capture"]
    for seq in range(6):
        opcode = 0x10 if seq % 2 == 0 else 0x20
        val = (seq + 1) * 15
        body = bytes([0xFE, 0x01, seq, opcode, (val >> 8) & 0xFF, val & 0xFF])
        crc = struct.pack("<H", crc16_modbus(body))
        lines.append(f"frame_{seq} | {(body + crc).hex(' ')}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def build_xmodem_frames_file(path: Path) -> Path:
    """Build a 5-frame capture using CRC-16/XMODEM big-endian."""
    lines = []
    for i in range(5):
        body = bytes([0xAA, 0x55, i, 0x03, 0x10 + i, 0x20 + i])
        crc = struct.pack(">H", crc16_xmodem(body))
        lines.append((body + crc).hex())
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def pe64_path(tmp_path: Path) -> Path:
    return build_synthetic_pe64(tmp_path / "sample_app.exe")


@pytest.fixture
def elf64_path(tmp_path: Path) -> Path:
    return build_synthetic_elf64(tmp_path / "sample_daemon.elf")


@pytest.fixture
def cortex_m_hex_path(tmp_path: Path) -> Path:
    return build_synthetic_cortex_m_hex(tmp_path / "stm32_motor.hex")


@pytest.fixture
def esp_idf_bin_path(tmp_path: Path) -> Path:
    return build_synthetic_esp_idf_bin(tmp_path / "esp32s3_app.bin")


@pytest.fixture
def asar_path(tmp_path: Path) -> Path:
    return build_synthetic_asar(tmp_path / "app.asar")


@pytest.fixture
def apk_path(tmp_path: Path) -> Path:
    return build_synthetic_apk(tmp_path / "mobile_demo.apk")


@pytest.fixture
def modbus_capture_path(tmp_path: Path) -> Path:
    return build_modbus_frames_file(tmp_path / "rs485_capture.txt")


@pytest.fixture
def xmodem_capture_path(tmp_path: Path) -> Path:
    return build_xmodem_frames_file(tmp_path / "xmodem_capture.txt")
