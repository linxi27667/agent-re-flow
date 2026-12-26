"""Static toolchain/packer fingerprinting and capa-style capability detection.

Clean-room zero-dependency synthesis inspired by:
  - mandiant/capa (declarative behavioral capability rules)
  - horsicq/Detect-It-Easy (compiler, runtime, packer, and embedded SDK fingerprinting)
"""

from __future__ import annotations

from typing import Any

from agent_re_flow.strings_crypto import scan_crypto_constants


def _collect_search_surface(
    kind: str,
    details: dict[str, Any],
    strings_sample: list[str] | None = None,
) -> tuple[set[str], set[str], list[str]]:
    """Return normalized (section_names, import_or_lib_names, extra_strings)."""
    sections: set[str] = set()
    imports_and_libs: set[str] = set()
    extra: list[str] = list(strings_sample or [])

    if isinstance(details, dict):
        for sec in details.get("sections", []) or []:
            if isinstance(sec, dict) and sec.get("name"):
                sections.add(str(sec["name"]).lower())

        if kind == "pe":
            imp_map = details.get("imports", {}) or {}
            for dll, funcs in imp_map.items():
                imports_and_libs.add(str(dll).lower())
                for fn in funcs or []:
                    imports_and_libs.add(str(fn).lower())
            for exp in details.get("exports", []) or []:
                imports_and_libs.add(str(exp).lower())
        elif kind == "elf":
            for lib in details.get("needed_libraries", []) or []:
                imports_and_libs.add(str(lib).lower())
        elif kind == "wasm":
            for imp in details.get("imports", []) or []:
                if isinstance(imp, dict):
                    mod = str(imp.get("module", "")).lower()
                    fld = str(imp.get("name", "")).lower()
                    if mod:
                        imports_and_libs.add(mod)
                    if fld:
                        imports_and_libs.add(fld)
                    if mod and fld:
                        imports_and_libs.add(f"{mod}.{fld}")
            for exp in details.get("exports", []) or []:
                if isinstance(exp, dict) and exp.get("name"):
                    imports_and_libs.add(str(exp["name"]).lower())
        elif kind == "apk":
            for lib in details.get("native_libs", []) or []:
                imports_and_libs.add(str(lib).lower())

    return sections, imports_and_libs, extra


def detect_toolchains_and_packers(
    data: bytes,
    kind: str,
    details: dict[str, Any],
) -> list[dict[str, Any]]:
    """Fingerprint compilers, runtimes, packers, frameworks, and embedded SDKs."""
    # Cap raw marker scans to 16 MiB for bounded latency on very large binaries
    blob = data if len(data) <= 16 * 1024 * 1024 else data[: 8 * 1024 * 1024] + data[-8 * 1024 * 1024 :]
    blob_lower = blob.lower()
    sections, imports_and_libs, _ = _collect_search_surface(kind, details)
    sec_info = details.get("security", {}) if isinstance(details, dict) else {}

    found: list[dict[str, Any]] = []

    def _add(name: str, category: str, confidence: str, evidence: list[str]) -> None:
        if evidence:
            found.append(
                {
                    "name": name,
                    "category": category,
                    "confidence": confidence,
                    "evidence": evidence[:6],
                }
            )

    def _has_marker(markers: list[tuple[str, bytes]], *, ci: bool = False) -> list[str]:
        hay = blob_lower if ci else blob
        hits: list[str] = []
        for label, needle in markers:
            target = needle.lower() if ci else needle
            if target in hay:
                hits.append(label)
        return hits

    # --- Packers / installers / protectors ---
    upx_ev: list[str] = []
    for s in ("upx0", "upx1", "upx2"):
        if s in sections:
            upx_ev.append(f"section:{s.upper()}")
    if b"UPX!" in blob:
        upx_ev.append("marker:UPX!")
    _add("UPX", "packer", "high" if len(upx_ev) >= 2 or b"UPX!" in blob else "medium", upx_ev)

    pyi_ev = _has_marker([("marker:MEI_magic", b"MEI\x0c\x0b\x0a\x0b\x0e"), ("marker:pyi-runtime", b"pyi-runtime-tmpdir")])
    _add("PyInstaller", "packer", "high" if "marker:MEI_magic" in pyi_ev else "medium", pyi_ev)

    nsis_ev = _has_marker([("marker:NullsoftInst", b"NullsoftInst"), ("marker:NSIS Error", b"NSIS Error")])
    _add("NSIS", "packer", "high" if "marker:NullsoftInst" in nsis_ev else "medium", nsis_ev)

    inno_ev = _has_marker([("marker:Inno Setup", b"Inno Setup")])
    _add("InnoSetup", "packer", "high" if inno_ev else "medium", inno_ev)

    if isinstance(details, dict):
        packed_secs: list[str] = []
        for sec in details.get("sections", []) or []:
            if not isinstance(sec, dict):
                continue
            sz = int(sec.get("raw_size", sec.get("size", 0)) or 0)
            ent = float(sec.get("entropy", 0.0) or 0.0)
            if ent >= 7.2 and sz >= 4096:
                packed_secs.append(f"section:{sec.get('name', '?')}(entropy={ent:.2f},size={sz})")
        if packed_secs:
            _add("HighEntropyPacked", "packer", "medium", packed_secs)

    # --- Runtimes / frameworks ---
    if kind == "pe" and sec_info.get("is_dotnet_clr"):
        _add(".NET CLR", "runtime", "high", ["pe:data_dir[14]_clr_header"])

    elec_ev: list[str] = []
    if kind == "asar":
        elec_ev.append("container:asar")
    elec_ev.extend(_has_marker([("marker:electron.asar", b"electron.asar"), ("marker:ELECTRON_RUN_AS_NODE", b"ELECTRON_RUN_AS_NODE")]))
    _add("Electron", "framework", "high" if elec_ev else "medium", elec_ev)

    flut_ev: list[str] = []
    if any("libflutter.so" in x for x in imports_and_libs):
        flut_ev.append("lib:libflutter.so")
    flut_ev.extend(_has_marker([("marker:_kDartVmSnapshot", b"_kDartVmSnapshot"), ("marker:_kDartIsolateSnapshot", b"_kDartIsolateSnapshot")]))
    _add("Flutter/Dart", "framework", "high" if flut_ev else "medium", flut_ev)

    qt_ev = [f"import_or_lib:{x}" for x in sorted(imports_and_libs) if "qt5core" in x or "qt6core" in x][:4]
    if not qt_ev:
        qt_ev.extend(_has_marker([("marker:Qt5Core", b"Qt5Core"), ("marker:Qt6Core", b"Qt6Core")]))
    _add("Qt", "framework", "high" if any("import_or_lib:" in e for e in qt_ev) else "medium", qt_ev)

    mfc_ev = [f"import_or_lib:{x}" for x in sorted(imports_and_libs) if x.startswith(("mfc140", "mfc120", "mfc100", "mfc90", "mfc42"))][:4]
    mfc_ev.extend(_has_marker([("marker:AFX_", b"AFX_"), ("marker:MFC", b"mfc140")], ci=False))
    _add("MFC", "framework", "high" if any("import_or_lib:" in e for e in mfc_ev) else "medium", mfc_ev)

    il2_ev = [f"import_or_lib:{x}" for x in sorted(imports_and_libs) if "il2cpp_init" in x or "gameassembly" in x][:4]
    il2_ev.extend(_has_marker([("marker:il2cpp_init", b"il2cpp_init"), ("marker:GameAssembly", b"GameAssembly")]))
    _add("Unity IL2CPP", "framework", "high" if il2_ev else "medium", il2_ev)

    # --- Compilers / languages ---
    rust_ev: list[str] = []
    if ".rustc" in sections:
        rust_ev.append("section:.rustc")
    rust_ev.extend(_has_marker([("marker:rustc/", b"rustc/"), ("marker:panicked at", b"panicked at"), ("marker:rust_begin_unwind", b"rust_begin_unwind")]))
    _add("Rust", "compiler", "high" if any(e in ("section:.rustc", "marker:rustc/") for e in rust_ev) else "medium", rust_ev)

    go_ev: list[str] = []
    if ".gopclntab" in sections:
        go_ev.append("section:.gopclntab")
    go_ev.extend(_has_marker([("marker:Go buildinfo", b"\xff Go buildinf:"), ("marker:Go buildinfo(txt)", b"Go buildinfo"), ("marker:runtime.main", b"runtime.main")]))
    _add("Go", "compiler", "high" if any("buildinfo" in e or "gopclntab" in e for e in go_ev) else "medium", go_ev)

    msvc_ev = [f"import:{x}" for x in sorted(imports_and_libs) if x.startswith(("vcruntime140", "msvcp140", "msvcr120", "msvcr100", "msvcr90"))][:4]
    if not msvc_ev:
        msvc_ev.extend(_has_marker([("marker:VCRUNTIME140", b"vcruntime140"), ("marker:MSVCP140", b"msvcp140"), ("marker:MSVCR120", b"msvcr120")], ci=True))
    if kind == "pe" and b"Rich" in blob[:0x400]:
        msvc_ev.append("pe:rich_header")
    _add("MSVC", "compiler", "high" if any(e.startswith("import:") for e in msvc_ev) else "medium", msvc_ev)

    gcc_ev = [f"lib:{x}" for x in sorted(imports_and_libs) if "libgcc_s" in x][:3]
    gcc_ev.extend(_has_marker([("marker:GCC: (", b"GCC: ("), ("marker:MinGW", b"MinGW")]))
    _add("MinGW/GCC", "compiler", "high" if "marker:GCC: (" in gcc_ev or any(e.startswith("lib:") for e in gcc_ev) else "medium", gcc_ev)

    clang_ev = _has_marker([("marker:clang version", b"clang version")])
    _add("Clang", "compiler", "high" if clang_ev else "medium", clang_ev)

    delphi_ev = _has_marker([("marker:Borland", b"Borland"), ("marker:TApplication", b"TApplication"), ("marker:Embarcadero", b"Embarcadero")])
    _add("Delphi/Borland", "compiler", "high" if len(delphi_ev) >= 2 else "medium", delphi_ev)

    # --- Embedded SDKs ---
    esp_ev = _has_marker([("marker:esp_idf_version", b"esp_idf_version"), ("marker:ESP-IDF", b"ESP-IDF")])
    _add("ESP-IDF", "mcu_sdk", "high" if esp_ev else "medium", esp_ev)

    stm_ev = _has_marker([("marker:HAL_Init", b"HAL_Init"), ("marker:STM32", b"STM32")])
    _add("STM32 HAL/Cube", "mcu_sdk", "high" if "marker:HAL_Init" in stm_ev else "medium", stm_ev)

    keil_ev = _has_marker([("marker:ARMCC", b"ARMCC"), ("marker:ARMCLANG", b"ARMCLANG")])
    _add("ARM Keil/MDK", "mcu_sdk", "high" if keil_ev else "medium", keil_ev)

    frtos_ev = _has_marker([("marker:pxCurrentTCB", b"pxCurrentTCB"), ("marker:xTaskCreate", b"xTaskCreate"), ("marker:FreeRTOS", b"FreeRTOS")])
    _add("FreeRTOS", "mcu_sdk", "high" if len(frtos_ev) >= 2 or "marker:pxCurrentTCB" in frtos_ev else "medium", frtos_ev)

    z_ev = _has_marker([("marker:zephyr", b"zephyr")], ci=True)
    _add("Zephyr", "mcu_sdk", "medium", z_ev)

    return found


# Declarative capa-style rules:
# (id, category, summary, crypto_prefixes, import_or_lib_substrings, raw_byte_markers_ci)
_CAPABILITY_RULES: list[tuple[str, str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = [
    (
        "crypto/symmetric-block",
        "crypto",
        "Symmetric block/stream cipher constants (AES, TEA/XTEA, ChaCha20/Salsa20)",
        ("AES_SBOX", "AES_INV_SBOX", "TEA_XTEA_DELTA", "CHACHA20"),
        (),
        (),
    ),
    (
        "crypto/hash-checksum",
        "crypto",
        "Cryptographic hash or CRC32 lookup constants (SHA-256, MD5, CRC32-IEEE)",
        ("SHA256_K", "MD5_IV", "CRC32_IEEE"),
        (),
        (),
    ),
    (
        "crypto/os-crypto-api",
        "crypto",
        "Calls OS or library cryptographic APIs (WinCrypt, BCrypt, OpenSSL EVP)",
        (),
        ("cryptencrypt", "cryptdecrypt", "bcryptencrypt", "bcryptdecrypt", "evp_encryptinit", "evp_decryptinit", "advapi32.dll", "bcrypt.dll", "libcrypto"),
        (),
    ),
    (
        "comm/serial-uart",
        "comm",
        "Serial port / UART configuration and communication",
        (),
        ("setcommstate", "setupcomm", "getcommstate", "tcsetattr", "tcgetattr"),
        ("termios", "usart", "\\\\.\\com"),
    ),
    (
        "comm/network-socket",
        "comm",
        "Low-level TCP/UDP socket networking",
        (),
        ("wsastartup", "wsasocket", "ws2_32.dll", "connect", "send", "recv", "socket"),
        (),
    ),
    (
        "comm/http-client",
        "comm",
        "HTTP/HTTPS client requests",
        (),
        ("winhttpopen", "internetopen", "httpsendrequest", "winhttp.dll", "wininet.dll", "libcurl"),
        ("fetch(", "axios."),
    ),
    (
        "comm/usb-hid",
        "comm",
        "USB / HID device enumeration or raw transfer",
        (),
        ("hidd_", "winusb_", "libusb", "setupdigetclassdevs", "hid.dll", "winusb.dll"),
        (),
    ),
    (
        "comm/industrial-protocol",
        "comm",
        "Industrial or IoT messaging protocol indicators (Modbus, AT, MQTT, CAN, Profinet)",
        (),
        (),
        ("modbus", "at+", "mqtt", "can_", "profinet"),
    ),
    (
        "gui/win32-window-control",
        "gui",
        "Win32 window messaging, lookup, or GUI automation",
        (),
        ("postmessagew", "postmessagea", "sendmessagew", "sendmessagea", "findwindoww", "findwindowa", "createwindowexw", "user32.dll"),
        (),
    ),
    (
        "fs/file-io",
        "fs",
        "File system open/read/write operations",
        (),
        ("createfilew", "createfilea", "readfile", "writefile", "fopen", "open64"),
        (),
    ),
    (
        "process/execution",
        "process",
        "Spawns or executes external processes or shell commands",
        (),
        ("createprocessw", "createprocessa", "shellexecutew", "shellexecutea", "winexec", "execve", "popen", "system"),
        (),
    ),
    (
        "persistence/registry",
        "persistence",
        "Windows Registry access or persistence indicators",
        (),
        ("regopenkeyex", "regsetvalueex", "regcreatekeyex", "regqueryvalueex"),
        ("hkey_",),
    ),
    (
        "anti-analysis/anti-debug",
        "anti-analysis",
        "Anti-debugging or debugger-detection APIs",
        (),
        ("isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "ptrace"),
        (),
    ),
    (
        "runtime/dynamic-loading",
        "runtime",
        "Dynamic library loading and symbol resolution",
        (),
        ("loadlibraryw", "loadlibrarya", "loadlibraryex", "getprocaddress", "dlopen", "dlsym"),
        (),
    ),
]


def detect_capabilities(
    data: bytes,
    kind: str,
    details: dict[str, Any],
    *,
    strings_sample: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Evaluate declarative capability rules against headers, imports, crypto constants, and markers."""
    _, imports_and_libs, extra_strings = _collect_search_surface(kind, details, strings_sample)
    crypto_hits = scan_crypto_constants(data) if len(data) <= 32 * 1024 * 1024 else []
    blob = data if len(data) <= 16 * 1024 * 1024 else data[: 8 * 1024 * 1024] + data[-8 * 1024 * 1024 :]
    blob_lower = blob.lower()
    extra_lower = [s.lower() for s in extra_strings]

    matched: list[dict[str, Any]] = []
    for cap_id, category, summary, crypto_prefixes, imp_needles, raw_markers in _CAPABILITY_RULES:
        evidence: list[str] = []

        if crypto_prefixes:
            for ch in crypto_hits:
                alg = str(ch["algorithm"])
                if any(alg.startswith(pfx) for pfx in crypto_prefixes):
                    evidence.append(f"crypto:{alg}")

        if imp_needles:
            for name in sorted(imports_and_libs):
                if any(needle in name for needle in imp_needles):
                    evidence.append(f"import:{name}")
                    if len(evidence) >= 6:
                        break

        if raw_markers:
            for m in raw_markers:
                mb = m.encode("ascii", errors="ignore")
                if mb and mb in blob_lower:
                    evidence.append(f"marker:{m}")
                elif any(m in es for es in extra_lower):
                    evidence.append(f"string:{m}")

        # Require CreateFile* + COM indicator specifically if serial matched via CreateFile?
        # Already handled cleanly because serial-uart checks dedicated serial APIs + COM device path.
        if cap_id == "comm/serial-uart" and not evidence:
            has_cf = any(n in imports_and_libs for n in ("createfilew", "createfilea"))
            if has_cf and (b"com1" in blob_lower or b"com2" in blob_lower or b"com3" in blob_lower):
                evidence.append("combo:CreateFile+COMx")

        if evidence:
            matched.append(
                {
                    "id": cap_id,
                    "category": category,
                    "summary": summary,
                    "evidence": evidence[:8],
                }
            )

    matched.sort(key=lambda item: item["id"])
    return matched
