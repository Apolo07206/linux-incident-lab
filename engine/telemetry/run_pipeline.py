#!/usr/bin/env python3
"""
linux-incident-lab - Orquestador del pipeline de telemetría real (G9-G12)

Se ejecuta en dos momentos dentro del contenedor (o en pruebas locales con --root/--telemetry-dir):
1. `pre-scenario`:
   - Sondea capacidades reales del entorno (`capability_probe.py`)
   - Si `auditd` tiene CAP_AUDIT_CONTROL operativo, intenta aplicar `/etc/audit/rules.d/lab-g11.rules`
   - Toma baseline inicial de identidad (`identity_audit.py snapshot`)
   - Toma baseline inicial FIM (`fim_monitor.py baseline`)
   - Toma snapshot inicial de procesos/red (`proc_net_collector.py snapshot`)
2. `post-scenario`:
   - Compara identidad actual vs baseline -> `identity_diff.json`
   - Captura snapshot actual de procesos/red -> `proc_snapshot.json`
   - Compara procesos iniciados/finalizados -> `proc_diff.json`
   - Compara integridad FIM actual vs baseline -> `fim_alerts.json`
   - Verifica bóveda anti-tampering (si existe) -> `tamper_report.json`
   - Normaliza todas las fuentes -> `events.jsonl`
   - Ejecuta correlación cruzada -> `correlation_report.json`
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from capability_probe import collect_capabilities
from correlator import correlate_events
from event_normalizer import collect_and_normalize
from fim_monitor import (
    DEFAULT_WATCH_PATHS,
    build_baseline,
    check_log_tampering,
    compare_baseline,
)
from identity_audit import (
    collect_identity_snapshot,
    correlate_auth_logs,
    diff_identity_snapshots,
)
from proc_net_collector import collect_full_snapshot, diff_process_snapshots


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def run_pre(root_dir: str, telemetry_dir: str) -> dict:
    tdir = Path(telemetry_dir)
    tdir.mkdir(parents=True, exist_ok=True)

    caps = collect_capabilities()
    write_json(tdir / "capabilities.json", caps)

    if caps.get("auditd", {}).get("available"):
        rules_src = HERE / "audit_rules.conf"
        auditctl = shutil.which("auditctl")
        if rules_src.is_file() and auditctl:
            subprocess.run([auditctl, "-R", str(rules_src)], check=False, capture_output=True)

    id_base = collect_identity_snapshot(root_dir)
    write_json(tdir / "identity_baseline.json", id_base)

    fim_base = build_baseline(DEFAULT_WATCH_PATHS, root_dir)
    write_json(tdir / "fim_baseline.json", fim_base)

    proc_before = collect_full_snapshot(root_dir)
    write_json(tdir / "proc_before.json", proc_before)

    return {"phase": "pre-scenario", "telemetry_mode": caps["telemetry_mode"]}


def run_post(root_dir: str, telemetry_dir: str) -> dict:
    tdir = Path(telemetry_dir)
    tdir.mkdir(parents=True, exist_ok=True)

    if not (tdir / "capabilities.json").is_file():
        write_json(tdir / "capabilities.json", collect_capabilities())

    if (tdir / "identity_baseline.json").is_file():
        id_base = json.loads((tdir / "identity_baseline.json").read_text(encoding="utf-8"))
        id_cur = collect_identity_snapshot(root_dir)
        write_json(tdir / "identity_diff.json", diff_identity_snapshots(id_base, id_cur))

    auth_log = Path(root_dir) / "var" / "log" / "auth.log"
    write_json(tdir / "auth_correlation.json", correlate_auth_logs(str(auth_log)))

    proc_now = collect_full_snapshot(root_dir)
    write_json(tdir / "proc_snapshot.json", proc_now)
    if (tdir / "proc_before.json").is_file():
        proc_before = json.loads((tdir / "proc_before.json").read_text(encoding="utf-8"))
        write_json(tdir / "proc_diff.json", diff_process_snapshots(proc_before, proc_now))

    if (tdir / "fim_baseline.json").is_file():
        fim_base = json.loads((tdir / "fim_baseline.json").read_text(encoding="utf-8"))
        fim_cur = build_baseline(fim_base.get("watch_paths", DEFAULT_WATCH_PATHS), root_dir)
        write_json(tdir / "fim_alerts.json", compare_baseline(fim_base, fim_cur))

    vault_dir = tdir / "vault"
    if (vault_dir / "vault_manifest.json").is_file():
        write_json(tdir / "tamper_report.json", check_log_tampering(str(vault_dir), root_dir))

    events = collect_and_normalize(root_dir, telemetry_dir)
    events_path = tdir / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")

    corr = correlate_events(events)
    write_json(tdir / "correlation_report.json", corr)

    return {
        "phase": "post-scenario",
        "events_normalized": len(events),
        "correlations": corr["correlation_count"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Pipeline de telemetría real G9-G12")
    parser.add_argument("phase", choices=["pre-scenario", "post-scenario", "refresh"])
    parser.add_argument("--root", default="/")
    parser.add_argument("--telemetry-dir", default="/var/lib/lab-telemetry")
    args = parser.parse_args()

    if args.phase == "pre-scenario":
        res = run_pre(args.root, args.telemetry_dir)
    else:
        res = run_post(args.root, args.telemetry_dir)
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
