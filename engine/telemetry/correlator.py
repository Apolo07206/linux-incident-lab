#!/usr/bin/env python3
"""
linux-incident-lab - Motor de Correlación de Incidentes (G12 / Fase 7)

Relaciona eventos normalizados (events.jsonl) por:
- Usuario / UID
- Dirección IP origen/destino
- PID / PPID
- Ruta de archivo afectado

Genera cadenas investigables (sin revelar soluciones del manifiesto) que permiten
al analista seguir la secuencia temporal:
  Autenticación SSH -> Cambio de cuenta/privilegio -> Ejecución/Persistencia ->
  Conexión de red -> Alteración de archivos/logs.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def correlate_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_pid: dict[int, list[dict[str, Any]]] = defaultdict(list)
    by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)

    counts_by_category: dict[str, int] = defaultdict(int)
    counts_by_severity: dict[str, int] = defaultdict(int)
    counts_by_provenance: dict[str, int] = defaultdict(int)

    for ev in events:
        counts_by_category[ev.get("category", "unknown")] += 1
        counts_by_severity[ev.get("severity", "info")] += 1
        counts_by_provenance[ev.get("provenance", "unknown")] += 1

        if ev.get("user"):
            by_user[ev["user"]].append(ev)
        if ev.get("src_ip") and ev["src_ip"] != "0.0.0.0":
            by_ip[ev["src_ip"]].append(ev)
        if ev.get("dst_ip") and ev["dst_ip"] != "0.0.0.0":
            by_ip[ev["dst_ip"]].append(ev)
        if ev.get("pid") is not None:
            by_pid[int(ev["pid"])].append(ev)
        if ev.get("file_path"):
            by_file[ev["file_path"]].append(ev)

    correlations: list[dict[str, Any]] = []

    for user, evs in sorted(by_user.items()):
        cats = sorted({e.get("category", "") for e in evs})
        high_or_crit = [e for e in evs if e.get("severity") in ("medium", "high", "critical")]
        if len(cats) >= 2 or len(high_or_crit) >= 2:
            correlations.append({
                "pivot_type": "user",
                "pivot_value": user,
                "categories": cats,
                "event_count": len(evs),
                "max_severity": (
                    "critical" if any(e.get("severity") == "critical" for e in evs)
                    else "high" if any(e.get("severity") == "high" for e in evs)
                    else "medium"
                ),
                "event_ids": [e["id"] for e in evs[:25]],
                "summary": f"Actividad cruzada para usuario '{user}' en {len(cats)} dominios ({', '.join(cats)})",
            })

    for ip, evs in sorted(by_ip.items()):
        cats = sorted({e.get("category", "") for e in evs})
        users = sorted({e["user"] for e in evs if e.get("user")})
        if len(evs) >= 2:
            correlations.append({
                "pivot_type": "ip",
                "pivot_value": ip,
                "categories": cats,
                "users": users,
                "event_count": len(evs),
                "max_severity": (
                    "critical" if any(e.get("severity") == "critical" for e in evs)
                    else "high" if any(e.get("severity") == "high" for e in evs)
                    else "medium"
                ),
                "event_ids": [e["id"] for e in evs[:25]],
                "summary": f"Origen/destino {ip} relacionado con {len(evs)} eventos (usuarios: {', '.join(users) or 'N/A'})",
            })

    for pid, evs in sorted(by_pid.items()):
        cats = sorted({e.get("category", "") for e in evs})
        if "network" in cats and ("process" in cats or "authentication" in cats):
            correlations.append({
                "pivot_type": "pid",
                "pivot_value": str(pid),
                "categories": cats,
                "event_count": len(evs),
                "max_severity": "high" if any(e.get("severity") in ("high", "critical") for e in evs) else "medium",
                "event_ids": [e["id"] for e in evs[:25]],
                "summary": f"PID {pid} vincula ejecución de proceso con socket/sesión ({', '.join(cats)})",
            })

    for fpath, evs in sorted(by_file.items()):
        sev_hits = [e for e in evs if e.get("severity") in ("high", "critical")]
        if len(evs) >= 2 or sev_hits:
            correlations.append({
                "pivot_type": "file",
                "pivot_value": fpath,
                "categories": sorted({e.get("category", "") for e in evs}),
                "event_count": len(evs),
                "max_severity": (
                    "critical" if any(e.get("severity") == "critical" for e in evs)
                    else "high" if sev_hits
                    else "medium"
                ),
                "event_ids": [e["id"] for e in evs[:25]],
                "summary": f"Artefacto {fpath} referenciado en {len(evs)} eventos ({', '.join(sorted({e.get('source','') for e in evs}))})",
            })

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_events": len(events),
        "counts_by_category": dict(counts_by_category),
        "counts_by_severity": dict(counts_by_severity),
        "counts_by_provenance": dict(counts_by_provenance),
        "correlation_count": len(correlations),
        "correlations": correlations,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Correlador de eventos normalizados G12")
    parser.add_argument("--events", default="/var/lib/lab-telemetry/events.jsonl")
    parser.add_argument("--out", default="/var/lib/lab-telemetry/correlation_report.json")
    args = parser.parse_args()

    epath = Path(args.events)
    if not epath.is_file():
        report = correlate_events([])
    else:
        events = [json.loads(line) for line in epath.read_text(encoding="utf-8").splitlines() if line.strip()]
        report = correlate_events(events)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"correlations": report["correlation_count"], "total_events": report["total_events"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
