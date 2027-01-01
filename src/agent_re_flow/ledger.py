"""Evidence-First Workspace Ledger, Deterministic Claim Verifier, and Differential Rebuild Oracle.

Synthesizes clean-room architectural patterns from:
  - morluto/rea (Evidence-backed findings & explicit unknowns/limits)
  - 2akouwu/reverify ("AI proposes, deterministic tools decide" — zero hallucinated claims + compaction rollover)
  - Dryxio/reagent (Differential rebuild verification & round-trip/oracle parity checks)
  - LING71671/open-reverselab (Persistent workspace knowledge graph & symbol annotations)
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import time
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.protocol import infer_protocol
from agent_re_flow.strings_crypto import extract_strings_and_iocs

SUPPORTED_CLAIM_TYPES: tuple[str, ...] = (
    "format_is",
    "has_string",
    "has_import",
    "has_export",
    "has_crypto",
    "has_bytes",
    "pe_rsrc_id",
    "has_capability",
    "exposure_max_score",
    "cortex_m_reset",
    "protocol_checksum",
    "touches_peripheral",
    "has_obfuscated_string",
)


def _default_knowledge() -> dict[str, Any]:
    return {
        "facts": [],
        "hypotheses": [],
        "annotations": [],
        "unknowns": [],
    }


class EvidenceLedger:
    """Persistent `.agent-re/` evidence, knowledge graph & claim ledger for an investigation workspace."""

    def __init__(self, workspace: str | Path = ".") -> None:
        self.workspace = Path(workspace).resolve()
        self.store_dir = self.workspace / ".agent-re"
        self.events_path = self.store_dir / "events.jsonl"
        self.summary_path = self.store_dir / "ledger.json"

    def _ensure_dir(self) -> None:
        self.store_dir.mkdir(parents=True, exist_ok=True)

    def _save_summary(self, summary: dict[str, Any]) -> None:
        self._ensure_dir()
        summary["updated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    def record(
        self,
        *,
        tool: str,
        target: str,
        backend: str,
        data: dict[str, Any],
        target_sha256: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        """Append an immutable evidence entry to events.jsonl and update ledger.json."""
        self._ensure_dir()
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        canonical = json.dumps({"ts": ts, "tool": tool, "target": target, "data": data}, sort_keys=True, ensure_ascii=False)
        ev_id = "EV-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12].upper()
        entry = {
            "evidence_id": ev_id,
            "timestamp_utc": ts,
            "tool": tool,
            "target": target,
            "target_sha256": target_sha256 or data.get("hashes", {}).get("sha256", "") or data.get("sha256", ""),
            "backend": backend,
            "notes": notes,
            "data": data,
        }
        with self.events_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

        summary = self.load_summary()
        summary["entries"].append(
            {
                "evidence_id": ev_id,
                "timestamp_utc": ts,
                "tool": tool,
                "target": target,
                "target_sha256": entry["target_sha256"],
                "backend": backend,
                "notes": notes,
            }
        )
        self._save_summary(summary)
        return entry

    def load_summary(self) -> dict[str, Any]:
        if self.summary_path.is_file():
            try:
                loaded = json.loads(self.summary_path.read_text(encoding="utf-8"))
                loaded.setdefault("entries", [])
                loaded.setdefault("claims", [])
                kg = loaded.setdefault("knowledge", _default_knowledge())
                for k in ("facts", "hypotheses", "annotations", "unknowns"):
                    kg.setdefault(k, [])
                return loaded
            except Exception:
                pass
        return {
            "schema": "agent-re-flow/evidence-ledger/v1",
            "workspace": str(self.workspace),
            "updated_utc": "",
            "entries": [],
            "claims": [],
            "knowledge": _default_knowledge(),
        }

    def list_entries(self, limit: int = 50) -> dict[str, Any]:
        summary = self.load_summary()
        entries = summary.get("entries", [])
        claims = summary.get("claims", [])
        kg = summary.get("knowledge", _default_knowledge())
        return {
            "workspace": str(self.workspace),
            "ledger_path": str(self.summary_path),
            "evidence_count": len(entries),
            "claim_count": len(claims),
            "annotation_count": len(kg.get("annotations", [])),
            "unknown_count": len(kg.get("unknowns", [])),
            "entries": entries[-limit:],
            "claims": claims[-limit:],
            "knowledge": kg,
        }

    def record_claim_verdict(self, verdict: dict[str, Any]) -> None:
        summary = self.load_summary()
        summary.setdefault("claims", []).append(verdict)
        kg = summary.setdefault("knowledge", _default_knowledge())
        if verdict.get("status") == "VERIFIED":
            kg.setdefault("facts", []).append(
                {
                    "statement": f"{verdict['claim_type']}({verdict['expected']})",
                    "target": verdict["target"],
                    "reason": verdict["reason"],
                    "verified_utc": verdict["verified_utc"],
                }
            )
        elif verdict.get("status") == "REFUTED":
            kg.setdefault("hypotheses", []).append(
                {
                    "statement": f"{verdict['claim_type']}({verdict['expected']})",
                    "target": verdict["target"],
                    "status": "REFUTED",
                    "reason": verdict["reason"],
                    "updated_utc": verdict["verified_utc"],
                }
            )
        self._save_summary(summary)

    def annotate(
        self,
        target: str,
        key: str,
        label: str,
        *,
        note: str = "",
        kind: str = "symbol",
        confidence: str = "analyst",
    ) -> dict[str, Any]:
        """Persist a symbol/offset/struct annotation in the workspace knowledge graph."""
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        rec = {
            "target": str(target),
            "address_or_symbol": str(key),
            "name": str(label),
            "kind": str(kind),
            "note": str(note),
            "confidence": str(confidence),
            "updated_utc": ts,
        }
        summary = self.load_summary()
        kg = summary.setdefault("knowledge", _default_knowledge())
        anns = kg.setdefault("annotations", [])
        # Upsert on (target, address_or_symbol)
        replaced = False
        for idx, existing in enumerate(anns):
            if existing.get("target") == rec["target"] and existing.get("address_or_symbol") == rec["address_or_symbol"]:
                anns[idx] = rec
                replaced = True
                break
        if not replaced:
            anns.append(rec)
        self._save_summary(summary)
        return rec

    def add_unknown(self, topic: str, detail: str, *, next_action: str = "") -> dict[str, Any]:
        """Record an explicit remaining unknown or boundary in the workspace."""
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        rec = {
            "topic": str(topic),
            "detail": str(detail),
            "next_action": str(next_action),
            "recorded_utc": ts,
        }
        summary = self.load_summary()
        kg = summary.setdefault("knowledge", _default_knowledge())
        kg.setdefault("unknowns", []).append(rec)
        self._save_summary(summary)
        return rec

    def export_handoff(self, *, out_md: str | Path | None = None) -> dict[str, Any]:
        """Export a compact context-compaction rollover snapshot of verified facts, notes & unknowns."""
        summary = self.load_summary()
        entries = summary.get("entries", [])
        claims = summary.get("claims", [])
        kg = summary.get("knowledge", _default_knowledge())

        verified = [c for c in claims if c.get("status") == "VERIFIED"]
        refuted = [c for c in claims if c.get("status") == "REFUTED"]
        annotations = kg.get("annotations", [])
        unknowns = kg.get("unknowns", [])
        recent_ev = entries[-10:]

        md_lines = [
            "# agent-re-flow Context Handoff Snapshot",
            "",
            f"- **Workspace**: `{self.workspace}`",
            f"- **Updated**: `{summary.get('updated_utc') or 'n/a'}`",
            f"- **Evidence**: `{len(entries)}` · **Verified**: `{len(verified)}` · **Refuted**: `{len(refuted)}` · **Annotations**: `{len(annotations)}` · **Open Unknowns**: `{len(unknowns)}`",
            "",
            "## Verified Facts (Ground Truth)",
        ]
        if verified:
            for c in verified[-30:]:
                md_lines.append(f"- `[VERIFIED]` `{c['claim_type']}({c['expected']})` on `{Path(c['target']).name}` — {c['reason']}")
        else:
            md_lines.append("- None recorded yet.")

        md_lines.extend(["", "## Refuted Hypotheses (Do Not Repeat)"])
        if refuted:
            for c in refuted[-20:]:
                md_lines.append(f"- `[REFUTED]` `{c['claim_type']}({c['expected']})` on `{Path(c['target']).name}` — {c['reason']}")
        else:
            md_lines.append("- None.")

        md_lines.extend(["", "## Symbol & Offset Annotations"])
        if annotations:
            for a in annotations[-30:]:
                note_part = f" — {a['note']}" if a.get("note") else ""
                md_lines.append(f"- `{a['address_or_symbol']}` -> **`{a['name']}`** ({a['kind']}, `{Path(a['target']).name}`){note_part}")
        else:
            md_lines.append("- None.")

        md_lines.extend(["", "## Open Unknowns & Next Actions"])
        if unknowns:
            for u in unknowns[-20:]:
                nxt = f" | Next: `{u['next_action']}`" if u.get("next_action") else ""
                md_lines.append(f"- **{u['topic']}**: {u['detail']}{nxt}")
        else:
            md_lines.append("- None recorded.")

        md_text = "\n".join(md_lines) + "\n"
        out_path_str: str | None = None
        if out_md is not None:
            op = Path(out_md).resolve()
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(md_text, encoding="utf-8")
            out_path_str = str(op)

        result: dict[str, Any] = {
            "workspace": str(self.workspace),
            "verified_facts": verified[-30:],
            "refuted_claims": refuted[-20:],
            "annotations": annotations[-30:],
            "open_unknowns": unknowns[-20:],
            "recent_evidence": recent_ev,
            "handoff_markdown": md_text,
        }
        if out_path_str is not None:
            result["out_md"] = out_path_str
        return result


def verify_claim(
    target: str | Path,
    claim_type: str,
    expected: str,
    *,
    workspace: str | Path | None = None,
) -> dict[str, Any]:
    """Mechanically verify a proposed RE claim against deterministic ground-truth tools.

    Supported claim_types (13):
      - `format_is`: e.g. expected="pe" | "elf" | "asar" | "apk" | "wasm" | "pcapng"
      - `has_string`: exact/substring match in ASCII/UTF-16LE strings
      - `has_import`: imported function or DLL name in PE binary
      - `has_export`: exported function/symbol name (PE export table or ELF nm/objdump)
      - `has_crypto`: crypto/CRC constant family name (e.g. "AES_SBOX", "SM4_SBOX", "CRC16_MODBUS")
      - `has_bytes`: "<hex>" anywhere in file OR "<offset>:<hex>" at exact file offset
      - `pe_rsrc_id`: integer Win32 RT_MENU/RT_DIALOG/RT_STRING command/control ID (dec or 0x hex)
      - `has_capability`: capability id/substring from deterministic capa-style engine
      - `exposure_max_score`: integer ceiling; VERIFIED iff audit exposure_score <= expected
      - `cortex_m_reset`: expected hex Reset_Handler address in Cortex-M firmware
      - `protocol_checksum`: expected checksum algorithm (e.g. "crc16_modbus_le")
      - `touches_peripheral`: MCU peripheral name (optionally `PERIPH:REG`, e.g. "USART1" or "USART1:CR1")
      - `has_obfuscated_string`: substring present in XOR/stack-string/Base64/Hex/Zlib/Gzip unmasked output
    """
    p = Path(target).resolve()
    ct = claim_type.strip().lower()
    exp = expected.strip()
    status = "UNVERIFIED"
    proof: Any = None
    reason = ""

    if ct == "format_is":
        tri = triage_artifact(p)
        actual = tri["kind"]
        status = "VERIFIED" if actual.lower() == exp.lower() else "REFUTED"
        proof = {"actual_kind": actual, "sha256": tri["hashes"]["sha256"]}
        reason = f"Observed artifact kind is {actual!r} (expected {exp!r})."

    elif ct == "has_string":
        res = extract_strings_and_iocs(p, min_length=4, max_strings=2000, include_crypto=False, pattern=None)
        matches = [s for s in res["strings"] if exp.lower() in s["value"].lower()]
        status = "VERIFIED" if matches else "REFUTED"
        proof = matches[:5]
        reason = f"Found {len(matches)} matching strings." if matches else f"Substring {exp!r} not found in extracted strings."

    elif ct == "has_import":
        tri = triage_artifact(p)
        if tri["kind"] != "pe":
            status = "UNVERIFIED"
            reason = f"Target kind is {tri['kind']!r}, not PE."
        else:
            imports = tri["details"].get("imports", {})
            hits = []
            for dll, funcs in imports.items():
                if exp.lower() in dll.lower():
                    hits.append({"dll": dll})
                for fn in funcs:
                    if exp.lower() in fn.lower():
                        hits.append({"dll": dll, "function": fn})
            status = "VERIFIED" if hits else "REFUTED"
            proof = hits[:10]
            reason = f"Matched {len(hits)} PE import entries." if hits else f"Import {exp!r} not found."

    elif ct == "has_export":
        tri = triage_artifact(p)
        if tri["kind"] == "pe":
            exps = tri["details"].get("exports", [])
            hits = [e for e in exps if exp.lower() in e.lower()]
            status = "VERIFIED" if hits else "REFUTED"
            proof = hits[:10]
            reason = f"Matched {len(hits)} PE exports." if hits else f"Export {exp!r} not found in PE export table."
        elif tri["kind"] == "wasm":
            exps = [e.get("name", "") for e in tri["details"].get("exports", [])]
            hits = [e for e in exps if exp.lower() in e.lower()]
            status = "VERIFIED" if hits else "REFUTED"
            proof = hits[:10]
            reason = f"Matched {len(hits)} WASM exports." if hits else f"Export {exp!r} not found in WASM."
        else:
            from agent_re_flow.disasm_bridge import list_native_symbols

            sym_res = list_native_symbols(p, max_symbols=500, filter_text=exp)
            if sym_res["backend_used"] == "none":
                status = "UNVERIFIED"
                reason = "No local nm/objdump available to inspect symbols."
            else:
                syms = sym_res.get("symbols") or sym_res.get("raw_symbol_lines") or []
                status = "VERIFIED" if syms else "REFUTED"
                proof = syms[:10]
                reason = f"Matched {len(syms)} symbols via {sym_res['backend_used']}." if syms else f"Symbol/export {exp!r} not found."

    elif ct == "has_crypto":
        from agent_re_flow.deobfuscate import scan_crypto_artifacts

        hits = [c for c in scan_crypto_artifacts(p.read_bytes()) if exp.lower() in c["algorithm"].lower()]
        status = "VERIFIED" if hits else "REFUTED"
        proof = hits
        reason = f"Matched crypto signatures: {[h['algorithm'] for h in hits]}" if hits else f"Crypto constant {exp!r} not present."

    elif ct == "has_bytes":
        raw = p.read_bytes()
        if ":" in exp:
            off_s, hex_s = exp.split(":", 1)
            off = int(off_s.strip(), 0)
            needle = bytes.fromhex(hex_s.replace(" ", "").replace("0x", ""))
            actual_slice = raw[off : off + len(needle)] if 0 <= off <= len(raw) else b""
            if actual_slice == needle and len(needle) > 0:
                status = "VERIFIED"
                proof = {"offset": hex(off), "bytes_hex": actual_slice.hex()}
                reason = f"Exact bytes {needle.hex()} verified at offset {hex(off)}."
            else:
                status = "REFUTED"
                proof = {"offset": hex(off), "expected_hex": needle.hex(), "actual_hex": actual_slice.hex()}
                reason = f"At {hex(off)}, observed {actual_slice.hex()!r} (expected {needle.hex()!r})."
        else:
            needle = bytes.fromhex(exp.replace(" ", "").replace("0x", ""))
            idx = raw.find(needle) if needle else -1
            if idx != -1:
                status = "VERIFIED"
                proof = {"offset": hex(idx), "bytes_hex": needle.hex()}
                reason = f"Found byte sequence {needle.hex()} at offset {hex(idx)}."
            else:
                status = "REFUTED"
                proof = {"expected_hex": needle.hex()}
                reason = f"Byte sequence {needle.hex()!r} not found in artifact."

    elif ct == "pe_rsrc_id":
        from agent_re_flow.pe_desktop import extract_pe_resources

        want_id = int(exp, 0)
        res = extract_pe_resources(p, max_items=1000)
        if not res.get("valid", True) and "error" in res:
            status = "UNVERIFIED"
            reason = str(res["error"])
        else:
            hits = []
            for m in res.get("menus", []) or []:
                for it in m.get("items", []) or []:
                    if it.get("id") == want_id:
                        hits.append({"kind": "RT_MENU", "id": want_id, "text": it.get("text", "")})
            for d in res.get("dialogs", []) or []:
                for ctl in d.get("controls", []) or []:
                    if ctl.get("id") == want_id:
                        hits.append({"kind": "RT_DIALOG", "id": want_id, "text": ctl.get("text", "")})
            for st in res.get("strings", []) or []:
                if st.get("id") == want_id:
                    hits.append({"kind": "RT_STRING", "id": want_id, "text": st.get("text", "")})
            status = "VERIFIED" if hits else "REFUTED"
            proof = hits[:10]
            reason = f"Found {len(hits)} Win32 resource entries with ID {want_id}." if hits else f"Resource ID {want_id} not found."

    elif ct == "has_capability":
        tri = triage_artifact(p)
        caps = tri.get("capabilities", [])
        hits = [c for c in caps if exp.lower() in str(c.get("id", "")).lower()]
        status = "VERIFIED" if hits else "REFUTED"
        proof = hits[:10]
        reason = f"Matched capabilities: {[h['id'] for h in hits]}" if hits else f"Capability {exp!r} not detected."

    elif ct == "exposure_max_score":
        from agent_re_flow.exposure_audit import audit_exposure

        ceiling = int(exp)
        aud = audit_exposure(p)
        actual_score = int(aud["exposure_score"])
        status = "VERIFIED" if actual_score <= ceiling else "REFUTED"
        proof = {
            "exposure_score": actual_score,
            "hardening_grade": aud["hardening_grade"],
            "max_allowed": ceiling,
        }
        reason = f"Exposure score {actual_score} (grade {aud['hardening_grade']}) vs max allowed {ceiling}."

    elif ct == "cortex_m_reset":
        fw = analyze_firmware(p)
        vt = fw["cortex_m_vector_table"]
        if not vt.get("detected"):
            status = "REFUTED"
            reason = "No valid ARM Cortex-M vector table detected."
        else:
            actual = str(vt["reset_handler"]).lower()
            status = "VERIFIED" if actual == exp.lower() else "REFUTED"
            proof = vt
            reason = f"Observed Reset_Handler={actual} (expected {exp.lower()})."

    elif ct == "protocol_checksum":
        proto = infer_protocol(p)
        best = proto.get("best_checksum")
        if not best:
            status = "REFUTED"
            reason = "No checksum algorithm achieved >=80% frame match."
        else:
            actual = best["algorithm"]
            status = "VERIFIED" if exp.lower() in actual.lower() else "REFUTED"
            proof = best
            reason = f"Best checksum={actual} ({best['match_rate']*100:.1f}% match)."

    elif ct == "touches_peripheral":
        from agent_re_flow.firmware_mmio import analyze_firmware_mmio

        want_periph, _, want_reg = exp.partition(":")
        want_periph = want_periph.strip().upper()
        want_reg = want_reg.strip().upper()
        mmio = analyze_firmware_mmio(p)
        matched_periphs = [
            per for per in mmio.get("peripherals", []) if per["name"].upper() == want_periph
        ]
        if matched_periphs and want_reg:
            reg_hits = [
                r
                for per in matched_periphs
                for r in per.get("registers", [])
                if r["name"].upper() == want_reg
            ]
            status = "VERIFIED" if reg_hits else "REFUTED"
            proof = {"mcu_profile": mmio["mcu_profile"], "peripheral": matched_periphs[0]["name"], "registers": reg_hits}
            reason = (
                f"Verified {want_periph}:{want_reg} access under profile {mmio['mcu_profile']}."
                if reg_hits
                else f"Peripheral {want_periph} touched, but register {want_reg} not observed."
            )
        elif matched_periphs:
            status = "VERIFIED"
            proof = {"mcu_profile": mmio["mcu_profile"], "peripheral": matched_periphs[0]}
            reason = f"Verified MMIO reference to {want_periph} ({matched_periphs[0]['base_address']}) under {mmio['mcu_profile']}."
        else:
            status = "REFUTED"
            proof = {
                "mcu_profile": mmio["mcu_profile"],
                "touched_peripherals": [per["name"] for per in mmio.get("peripherals", [])[:20]],
            }
            reason = f"Peripheral {want_periph!r} not observed under profile {mmio['mcu_profile']}."

    elif ct == "has_obfuscated_string":
        from agent_re_flow.deobfuscate import deobfuscate_artifact

        deob = deobfuscate_artifact(p, cribs=[exp] if len(exp) >= 4 else None)
        matches: list[dict[str, Any]] = []
        exp_lo = exp.lower()
        for item in deob["xor_single_byte"] + deob["xor_rolling"]:
            if exp_lo in str(item["decoded"]).lower():
                matches.append(item)
        for item in deob["stack_strings"]:
            if exp_lo in str(item["value"]).lower():
                matches.append(item)
        for item in deob["encoded_payloads"]:
            if exp_lo in str(item["preview"]).lower():
                matches.append(item)
        status = "VERIFIED" if matches else "REFUTED"
        proof = matches[:8]
        reason = (
            f"Unmasked {len(matches)} obfuscated match(es) for {exp!r}."
            if matches
            else f"No XOR, stack-string, Base64, Hex, or compressed payload unmasked to {exp!r}."
        )

    else:
        status = "UNVERIFIED"
        reason = f"Unsupported claim_type={claim_type!r}. Supported: {', '.join(SUPPORTED_CLAIM_TYPES)}."

    verdict = {
        "target": str(p),
        "claim_type": ct,
        "expected": exp,
        "status": status,
        "reason": reason,
        "proof": proof,
        "verified_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if workspace is not None:
        EvidenceLedger(workspace).record_claim_verdict(verdict)
    return verdict


def verify_rebuild_vectors(
    module_path: str | Path,
    func_name: str,
    vectors_path: str | Path,
    *,
    roundtrip_func: str | None = None,
    oracle_cmd: list[str] | None = None,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Differential Rebuild Oracle: verify a reconstructed Python function against golden I/O vectors.

    Supports optional `roundtrip_func` (verifies inv_fn(fn(x)) == x) and optional live subprocess
    `oracle_cmd` (no shell=True, feeds raw bytes via stdin and compares stdout byte-for-byte).
    """
    vec_p = Path(vectors_path).resolve()
    if not vec_p.is_file():
        raise FileNotFoundError(f"Vectors file not found: {vec_p}")

    vectors = json.loads(vec_p.read_text(encoding="utf-8"))
    if not isinstance(vectors, list) or not vectors:
        raise ValueError("Vectors JSON must be a non-empty list")

    fn = None
    inv_fn = None
    mod_label = str(module_path)
    if str(module_path) != "-":
        mod_p = Path(module_path).resolve()
        if not mod_p.is_file():
            raise FileNotFoundError(f"Reconstructed module not found: {mod_p}")
        mod_label = str(mod_p)
        spec = importlib.util.spec_from_file_location("agent_re_rebuild_target", mod_p)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Cannot load module from {mod_p}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fn = getattr(module, func_name, None)
        if not callable(fn):
            raise AttributeError(f"Function {func_name!r} not found or not callable in {mod_p}")
        if roundtrip_func:
            inv_fn = getattr(module, roundtrip_func, None)
            if not callable(inv_fn):
                raise AttributeError(f"Roundtrip function {roundtrip_func!r} not found or not callable in {mod_p}")
    elif not oracle_cmd:
        raise ValueError("module_path='-' requires oracle_cmd")

    def _hydrate(val: Any) -> Any:
        if isinstance(val, dict) and set(val.keys()) == {"hex"}:
            return bytes.fromhex(val["hex"])
        return val

    def _normalize(val: Any) -> Any:
        if isinstance(val, (bytes, bytearray)):
            return {"hex": bytes(val).hex()}
        return val

    passed = 0
    rt_passed = 0
    results: list[dict[str, Any]] = []
    for i, case in enumerate(vectors):
        cname = str(case.get("name", f"case_{i+1}"))
        args = [_hydrate(a) for a in case.get("args", [])]
        kwargs = {k: _hydrate(v) for k, v in case.get("kwargs", {}).items()}
        expected = case["expected"]
        case_rec: dict[str, Any] = {"name": cname, "expected": expected}

        try:
            if fn is not None:
                actual_raw = fn(*args, **kwargs)
                actual = _normalize(actual_raw)
                ok = actual == expected
                case_rec["actual"] = actual
            else:
                actual_raw = None
                actual = None
                ok = True

            if oracle_cmd:
                stdin_bytes = b""
                if args:
                    first = args[0]
                    stdin_bytes = bytes(first) if isinstance(first, (bytes, bytearray)) else str(first).encode("utf-8")
                proc = subprocess.run(
                    list(oracle_cmd),
                    input=stdin_bytes,
                    capture_output=True,
                    timeout=timeout_sec,
                    check=False,
                )
                oracle_out = proc.stdout
                if fn is not None and isinstance(actual_raw, (bytes, bytearray)):
                    oracle_ok = oracle_out == bytes(actual_raw)
                else:
                    oracle_norm = _normalize(oracle_out)
                    oracle_ok = oracle_norm == expected
                    if fn is None:
                        actual = oracle_norm
                        case_rec["actual"] = actual
                case_rec["oracle_ok"] = oracle_ok
                case_rec["oracle_returncode"] = proc.returncode
                ok = ok and oracle_ok

            if roundtrip_func and inv_fn is not None and fn is not None and args:
                rt_val = _normalize(inv_fn(actual_raw))
                orig_val = _normalize(args[0])
                rt_ok = rt_val == orig_val
                case_rec["roundtrip_ok"] = rt_ok
                if rt_ok:
                    rt_passed += 1
            elif roundtrip_func:
                case_rec["roundtrip_ok"] = False

            case_rec["passed"] = ok
            if ok:
                passed += 1
            results.append(case_rec)
        except Exception as exc:
            case_rec["passed"] = False
            case_rec["error"] = str(exc)
            results.append(case_rec)

    all_passed = passed == len(vectors)
    out: dict[str, Any] = {
        "module": mod_label,
        "function": func_name,
        "vectors_file": str(vec_p),
        "passed": passed,
        "total": len(vectors),
        "parity_rate": round(passed / len(vectors), 4),
        "all_passed": all_passed,
        "cases": results,
    }
    if roundtrip_func:
        out["roundtrip_func"] = roundtrip_func
        out["roundtrip_passed"] = rt_passed
        out["roundtrip_all_passed"] = rt_passed == len(vectors)
        out["all_passed"] = all_passed and (rt_passed == len(vectors))
    if oracle_cmd:
        out["oracle_cmd"] = list(oracle_cmd)
    return out
