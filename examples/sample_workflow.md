# Sample End-to-End Investigation Workflow

This walkthrough demonstrates an evidence-first reverse-engineering session combining `agent-re-flow`'s zero-dependency core with `morluto/rea`:

## 1. Environment Check
```bash
uv run agent-re doctor
uv run agent-re rea status
```

## 2. Firmware Triage & MCU Hardware Hint Export
```bash
uv run agent-re triage motor_ctrl.hex --workspace ./case01
uv run agent-re firmware motor_ctrl.hex --export-mcu-hints ./case01/re_hardware_hints.json
uv run agent-re verify motor_ctrl.hex cortex_m_reset 0x08000101 --workspace ./case01
```

## 3. Field Protocol Inference & Dissector Generation
```bash
uv run agent-re protocol ./rs485_frames.txt --scaffold-out ./case01/rs485_dissector.py
uv run agent-re verify ./rs485_frames.txt protocol_checksum crc16_modbus_le --workspace ./case01
```

## 4. Escalating to `morluto/rea` Base Engine
```bash
uv run agent-re rea search decompile
uv run agent-re rea run analyze ./target.elf --dry-run
uv run agent-re rea run analyze ./target.elf --workspace ./case01
```

## 5. Differential Rebuild Verification & Offline Report
```bash
uv run agent-re rebuild-check ./case01/rs485_dissector.py parse_frame ./golden_vectors.json
uv run agent-re report motor_ctrl.hex --out-dir ./case01/report
```
