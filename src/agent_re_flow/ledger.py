"""Evidence-First Workspace Ledger, Deterministic Claim Verifier, and Differential Rebuild Oracle.

Synthesizes clean-room architectural patterns from:
  - morluto/rea (Evidence-backed findings & explicit unknowns/limits)
  - 2akouwu/reverify ("AI proposes, deterministic tools decide" — zero hallucinated claims)
  - Dryxio/reagent (Differential rebuild verification against golden I/O test vectors)
  - LING71671/open-reverselab (Persistent workspace knowledge base across investigation steps)
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import time
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.protocol import infer_protocol
from agent_re_flow.strings_crypto import extract_strings_and_iocs


class EvidenceLedger:
    """Persistent `.agent-re/` evidence & claim ledger for an investigation workspace."""

    def __init__(self, workspace: str | Path = ".") -> None:
        self.workspace = Path(workspace).resolve()
        self.store_dir = self.workspace / ".agent-re"
        self.events_path = self.store_dir / "events.jsonl"
        self.summary_path = self.store_dir / "ledger.json"

    def _ensure_dir(self) -> None:
        self.store_dir.mkdir(parents=True, exist_ok=True)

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
        summary["updated_utc"] = ts
        self.summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        return entry

    def load_summary(self) -> dict[str, Any]:
        if self.summary_path.is_file():
            try:
                return json.loads(self.summary_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {
            "schema": "agent-re-flow/evidence-ledger/v1",
            "workspace": str(self.workspace),
            "updated_utc": "",
            "entries": [],
            "claims": [],
        }

    def list_entries(self, limit: int = 50) -> dict[str, Any]:
        summary = self.load_summary()
        entries = summary.get("entries", [])
        claims = summary.get("claims", [])
        return {
            "workspace": str(self.workspace),
            "ledger_path": str(self.summary_path),
            "evidence_count": len(entries),
            "claim_count": len(claims),
            "entries": entries[-limit:],
            "claims": claims[-limit:],
        }

    def record_claim_verdict(self, verdict: dict[str, Any]) -> None:
        self._ensure_dir()
        summary = self.load_summary()
        summary.setdefault("claims", []).append(verdict)
        summary["updated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")


def verify_claim(
    target: str | Path,
    claim_type: str,
    expected: str,
    *,
    workspace: str | Path | None = None,
) -> dict[str, Any]:
    """Mechanically verify a proposed RE claim against ground-truth deterministic tools.

    Supported claim_types:
      - `format_is`: e.g. expected="pe" | "elf" | "asar" | "apk"
      - `has_string`: exact/substring match in ASCII/UTF-16LE strings
      - `has_import`: imported function or DLL name in PE binary
      - `has_crypto`: crypto constant family name (e.g. "AES_SBOX", "SHA256_K_LE")
      - `cortex_m_reset`: expected hex Reset_Handler address in Cortex-M firmware
      - `protocol_checksum`: expected checksum algorithm (e.g. "crc16_modbus_le")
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

    elif ct == "has_crypto":
        res = extract_strings_and_iocs(p, min_length=6, max_strings=10, include_crypto=True)
        hits = [c for c in res.get("crypto_constants", []) if exp.lower() in c["algorithm"].lower()]
        status = "VERIFIED" if hits else "REFUTED"
        proof = hits
        reason = f"Matched crypto signatures: {[h['algorithm'] for h in hits]}" if hits else f"Crypto constant {exp!r} not present."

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

    else:
        status = "UNVERIFIED"
        reason = f"Unsupported claim_type={claim_type!r}. Supported: format_is, has_string, has_import, has_crypto, cortex_m_reset, protocol_checksum."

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
) -> dict[str, Any]:
    """Differential Rebuild Oracle: verify a reconstructed Python function against golden I/O vectors.

    Vector file JSON schema:
      [{"name": "case1", "args": [...], "kwargs": {...}, "expected": ...}]
      Hex byte inputs can be passed via {"hex": "..."} or raw values.
    """
    mod_p = Path(module_path).resolve()
    vec_p = Path(vectors_path).resolve()
    if not mod_p.is_file():
        raise FileNotFoundError(f"Reconstructed module not found: {mod_p}")
    if not vec_p.is_file():
        raise FileNotFoundError(f"Vectors file not found: {vec_p}")

    spec = importlib.util.spec_from_file_location("agent_re_rebuild_target", mod_p)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load module from {mod_p}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fn = getattr(module, func_name, None)
    if not callable(fn):
        raise AttributeError(f"Function {func_name!r} not found or not callable in {mod_p}")

    vectors = json.loads(vec_p.read_text(encoding="utf-8"))
    if not isinstance(vectors, list) or not vectors:
        raise ValueError("Vectors JSON must be a non-empty list")

    def _hydrate(val: Any) -> Any:
        if isinstance(val, dict) and set(val.keys()) == {"hex"}:
            return bytes.fromhex(val["hex"])
        return val

    def _normalize(val: Any) -> Any:
        if isinstance(val, (bytes, bytearray)):
            return {"hex": bytes(val).hex()}
        return val

    passed = 0
    results: list[dict[str, Any]] = []
    for i, case in enumerate(vectors):
        cname = str(case.get("name", f"case_{i+1}"))
        args = [_hydrate(a) for a in case.get("args", [])]
        kwargs = {k: _hydrate(v) for k, v in case.get("kwargs", {}).items()}
        expected = case["expected"]
        try:
            actual_raw = fn(*args, **kwargs)
            actual = _normalize(actual_raw)
            ok = actual == expected
            if ok:
                passed += 1
            results.append({"name": cname, "passed": ok, "expected": expected, "actual": actual})
        except Exception as exc:
            results.append({"name": cname, "passed": False, "expected": expected, "error": str(exc)})

    return {
        "module": str(mod_p),
        "function": func_name,
        "vectors_file": str(vec_p),
        "passed": passed,
        "total": len(vectors),
        "parity_rate": round(passed / len(vectors), 4),
        "all_passed": passed == len(vectors),
        "cases": results,
    }
