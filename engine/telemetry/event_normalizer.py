#!/usr/bin/env python3
"""
linux-incident-lab - Recolector y Normalizador Central de Eventos (Fase 7)

Unifica fuentes heterogéneas en un esquema JSONL común sin inventar campos:
- /var/log/auth.log
- /var/log/syslog
- /var/log/cron.log
- /var/log/journal-sim/*.service.log
- /var/log/audit/audit.log (cuando auditd esté activo)
- identity_diff.json (G9)
- proc_snapshot.json / proc_diff.json (G10 + G12)
- fim_alerts.json / tamper_report.json (G11)

Clasificación estricta de procedencia ('provenance'):
- real_execution: procesos o sockets reales en ejecución observados vía /proc
- real_telemetry: eventos registrados por demonios/monitores reales (sshd, PAM, FIM SHA-256, auditd)
- synthetic_event: eventos inyectados sintéticamente en bitácoras cuando no hubo conexión externa real
- planted_evidence: artefactos estáticos plantados de demostración
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pwd
import re
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SYSLOG_LINE_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s?(.*)$"
)
SSH_ACCEPT_RE = re.compile(r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)")
SSH_FAIL_RE = re.compile(r"Failed\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)")
SSH_INVALID_RE = re.compile(r"Invalid user\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)")
SUDO_RE = re.compile(r"^(\S+)\s+:.*TTY=(\S+)\s+;\s+PWD=(\S+)\s+;\s+USER=(\S+)\s+;\s+COMMAND=(.+)$")
CRON_CMD_RE = re.compile(r"\((\S+)\)\s+CMD\s+\((.+)\)$")


def resolve_uid(username: str | None) -> int | None:
    if not username:
        return None
    try:
        return pwd.getpwnam(username).pw_uid
    except KeyError:
        return None


def make_event(
    *,
    idx: int,
    timestamp: str,
    source: str,
    category: str,
    event_type: str,
    severity: str,
    provenance: str,
    host: str,
    outcome: str,
    details: str,
    raw_event: str,
    user: str | None = None,
    uid: int | None = None,
    pid: int | None = None,
    ppid: int | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    port: int | None = None,
    file_path: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    digest = hashlib.sha1(f"{idx}:{source}:{timestamp}:{raw_event}".encode("utf-8", errors="replace")).hexdigest()[:12]
    return {
        "id": f"EVT-{idx:05d}-{digest}",
        "timestamp": timestamp,
        "source": source,
        "category": category,
        "event_type": event_type,
        "severity": severity,
        "provenance": provenance,
        "host": host,
        "user": user,
        "uid": uid if uid is not None else resolve_uid(user),
        "pid": pid,
        "ppid": ppid,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "port": port,
        "file_path": file_path,
        "outcome": outcome,
        "details": details,
        "extra": extra or {},
        "raw_event": raw_event,
    }


def detect_log_provenance(line: str) -> str:
    if any(
        tok in line
        for tok in (
            "MockFingerprint",
            "[SYNTH]",
            "192.168.56.",
            "10.10.42.",
            "172.16.31.",
            "LabEvidenceBeforeTamper",
            "boot-1",
        )
    ):
        return "synthetic_event"
    return "real_telemetry"


def normalize_text_logs(root: Path, hostname: str, start_idx: int) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    idx = start_idx

    files = [
        ("/var/log/auth.log", root / "var" / "log" / "auth.log"),
        ("/var/log/syslog", root / "var" / "log" / "syslog"),
        ("/var/log/cron.log", root / "var" / "log" / "cron.log"),
    ]
    journal_dir = root / "var" / "log" / "journal-sim"
    if journal_dir.is_dir():
        for jf in sorted(journal_dir.glob("*.log")):
            if jf.name in ("kernel.log", "boot.log", "boot-1.log"):
                continue
            files.append((f"/var/log/journal-sim/{jf.name}", jf))

    for source_path, fpath in files:
        if not fpath.is_file():
            continue
        try:
            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        for raw in lines:
            line = re.sub(r"\s+\[P=[0-7]\]$", "", raw.strip())
            if not line:
                continue
            m = SYSLOG_LINE_RE.match(line)
            if not m:
                continue
            ts, host, proc_name, pid_str, msg = m.groups()
            pid = int(pid_str) if pid_str else None
            prov = detect_log_provenance(line)

            category = "process"
            event_type = f"{proc_name.strip()}_log"
            severity = "info"
            user = None
            src_ip = None
            dst_ip = None
            port = None
            file_path = None
            outcome = "observed"

            if sm := SSH_ACCEPT_RE.search(msg):
                method, user, src_ip, port_s = sm.groups()
                category = "authentication"
                event_type = "ssh_login_accepted"
                severity = "medium" if user != "auditor" else "info"
                port = int(port_s)
                outcome = "success"
            elif sm := SSH_FAIL_RE.search(msg):
                method, user, src_ip, port_s = sm.groups()
                category = "authentication"
                event_type = "ssh_login_failed"
                severity = "medium"
                port = int(port_s)
                outcome = "failure"
            elif sm := SSH_INVALID_RE.search(msg):
                user, src_ip, port_s = sm.groups()
                category = "authentication"
                event_type = "ssh_invalid_user"
                severity = "medium"
                port = int(port_s)
                outcome = "failure"
            elif proc_name.strip() == "sudo" and (sm := SUDO_RE.search(msg)):
                user, _tty, _pwd, target_u, cmd = sm.groups()
                category = "privilege"
                event_type = "sudo_command"
                severity = "high" if "/etc/shadow" in cmd or "cat /var/log" in cmd else "medium"
                outcome = "success"
                if "/etc/" in cmd or "/var/log/" in cmd:
                    m_fp = re.search(r"(/[^\s;]+)", cmd)
                    if m_fp:
                        file_path = m_fp.group(1)
            elif "incorrect password attempts" in msg or "authentication failure" in msg:
                category = "privilege"
                event_type = "sudo_auth_failure"
                severity = "high"
                outcome = "failure"
                um = re.search(r"user=(\S+)", msg)
                if um:
                    user = um.group(1)
            elif "FAILED SU" in msg or "(to " in msg:
                category = "privilege"
                event_type = "su_attempt"
                severity = "high" if "FAILED" in msg else "medium"
                outcome = "failure" if "FAILED" in msg else "success"
            elif "CRON" in proc_name and (cm := CRON_CMD_RE.search(msg)):
                user, cmd = cm.groups()
                category = "persistence"
                event_type = "cron_execution"
                severity = "low"
                outcome = "success"
                m_fp = re.search(r"(/[^\s>]+)", cmd)
                if m_fp:
                    file_path = m_fp.group(1)
            elif "local socket" in msg or "socket local" in msg:
                category = "network"
                event_type = "local_socket_bound"
                severity = "medium"
                pm = re.search(r"127\.0\.0\.1:(\d+)", msg)
                if pm:
                    dst_ip = "127.0.0.1"
                    port = int(pm.group(1))
                um = re.search(r"(?:uid=|usuario )([a-zA-Z0-9_-]+)", msg)
                if um:
                    user = um.group(1)
            elif "useradd" in proc_name or "usermod" in proc_name or "chpasswd" in proc_name:
                category = "authentication"
                event_type = f"account_{proc_name.strip()}"
                severity = "medium"
                outcome = "success"

            idx += 1
            events.append(
                make_event(
                    idx=idx,
                    timestamp=ts,
                    source=source_path,
                    category=category,
                    event_type=event_type,
                    severity=severity,
                    provenance=prov,
                    host=host or hostname,
                    user=user,
                    pid=pid,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    port=port,
                    file_path=file_path,
                    outcome=outcome,
                    details=msg,
                    raw_event=raw,
                )
            )
    return events


def normalize_telemetry_artifacts(telemetry_dir: Path, hostname: str, start_idx: int) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    idx = start_idx

    id_diff_path = telemetry_dir / "identity_diff.json"
    if id_diff_path.is_file():
        data = json.loads(id_diff_path.read_text(encoding="utf-8"))
        ts = data.get("compared_at", datetime.now(timezone.utc).isoformat())
        for item in data.get("anomalies", []):
            idx += 1
            t = item.get("type", "identity_change")
            cat = "privilege" if "sudo" in t or "uid_zero" in t or "group" in t else "authentication"
            events.append(
                make_event(
                    idx=idx,
                    timestamp=ts,
                    source="g9_identity_audit",
                    category=cat,
                    event_type=t,
                    severity=item.get("severity", "medium"),
                    provenance="real_telemetry",
                    host=hostname,
                    user=item.get("user"),
                    uid=item.get("uid"),
                    file_path=item.get("file_path"),
                    outcome="detected",
                    details=item.get("details", ""),
                    raw_event=json.dumps(item, ensure_ascii=False),
                )
            )

    fim_path = telemetry_dir / "fim_alerts.json"
    if fim_path.is_file():
        data = json.loads(fim_path.read_text(encoding="utf-8"))
        ts = data.get("checked_at", datetime.now(timezone.utc).isoformat())
        for alert in data.get("alerts", []):
            idx += 1
            fp = alert.get("file_path")
            cat = "persistence" if fp and any(k in fp for k in ("cron", "systemd", "authorized_keys")) else "integrity"
            if alert.get("event_type", "").startswith("log_"):
                cat = "integrity"
            events.append(
                make_event(
                    idx=idx,
                    timestamp=ts,
                    source="g11_fim_monitor",
                    category=cat,
                    event_type=alert.get("event_type", "fim_alert"),
                    severity=alert.get("severity", "medium"),
                    provenance="real_telemetry",
                    host=hostname,
                    file_path=fp,
                    outcome="detected",
                    details=alert.get("details", ""),
                    raw_event=json.dumps(alert, ensure_ascii=False),
                )
            )

    tamper_path = telemetry_dir / "tamper_report.json"
    if tamper_path.is_file():
        data = json.loads(tamper_path.read_text(encoding="utf-8"))
        ts = data.get("checked_at", datetime.now(timezone.utc).isoformat())
        for finding in data.get("findings", []):
            idx += 1
            events.append(
                make_event(
                    idx=idx,
                    timestamp=ts,
                    source="g11_sealed_vault",
                    category="integrity",
                    event_type=finding.get("event_type", "log_tampering"),
                    severity=finding.get("severity", "critical"),
                    provenance="real_telemetry",
                    host=hostname,
                    file_path=finding.get("file_path"),
                    outcome="detected",
                    details=finding.get("details", ""),
                    extra={"missing_lines_sample": finding.get("missing_lines_sample", [])},
                    raw_event=json.dumps(finding, ensure_ascii=False),
                )
            )

    proc_path = telemetry_dir / "proc_snapshot.json"
    if proc_path.is_file():
        data = json.loads(proc_path.read_text(encoding="utf-8"))
        ts = data.get("captured_at", datetime.now(timezone.utc).isoformat())
        for p in data.get("processes", []):
            cmd = p.get("cmdline", "")
            if any(k in cmd for k in ("/dev/shm", "/var/tmp", "libexec", "sys_probe", "app_inventario", "sshd", "cron")):
                idx += 1
                events.append(
                    make_event(
                        idx=idx,
                        timestamp=p.get("started_at") or ts,
                        source="/proc",
                        category="process",
                        event_type="process_running",
                        severity="high" if any(k in cmd for k in ("/dev/shm", "/var/tmp")) else "info",
                        provenance="real_execution",
                        host=hostname,
                        user=p.get("user"),
                        uid=p.get("uid"),
                        pid=p.get("pid"),
                        ppid=p.get("ppid"),
                        file_path=p.get("exe"),
                        outcome="active",
                        details=f"PID={p.get('pid')} PPID={p.get('ppid')} cmd={cmd}",
                        extra={"cwd": p.get("cwd"), "euid": p.get("euid")},
                        raw_event=json.dumps(p, ensure_ascii=False),
                    )
                )

        for conn in data.get("network_connections", []):
            idx += 1
            sev = "medium" if conn.get("local_port") not in (22, 8080) and conn.get("state") in ("LISTEN", "ESTABLISHED") else "info"
            events.append(
                make_event(
                    idx=idx,
                    timestamp=ts,
                    source="/proc/net",
                    category="network",
                    event_type=f"socket_{str(conn.get('state', 'unknown')).lower()}",
                    severity=sev,
                    provenance="real_execution",
                    host=hostname,
                    user=conn.get("user"),
                    uid=conn.get("uid"),
                    pid=conn.get("pid"),
                    src_ip=conn.get("local_ip"),
                    dst_ip=conn.get("remote_ip"),
                    port=conn.get("local_port") if conn.get("state") == "LISTEN" else (conn.get("remote_port") or conn.get("local_port")),
                    outcome="active",
                    details=f"{conn.get('proto')} {conn.get('local_ip')}:{conn.get('local_port')} -> {conn.get('remote_ip')}:{conn.get('remote_port')} [{conn.get('state')}] proc={conn.get('process') or 'unknown'}",
                    raw_event=json.dumps(conn, ensure_ascii=False),
                )
            )

    proc_diff_path = telemetry_dir / "proc_diff.json"
    if proc_diff_path.is_file():
        data = json.loads(proc_diff_path.read_text(encoding="utf-8"))
        for p in data.get("finished_processes", []):
            idx += 1
            events.append(
                make_event(
                    idx=idx,
                    timestamp=p.get("ended_at") or data.get("after_at", ""),
                    source="/proc_diff",
                    category="process",
                    event_type="process_exited",
                    severity="low",
                    provenance="real_execution",
                    host=hostname,
                    user=p.get("user"),
                    uid=p.get("uid"),
                    pid=p.get("pid"),
                    ppid=p.get("ppid"),
                    file_path=p.get("exe"),
                    outcome="completed",
                    details=f"Proceso finalizado PID={p.get('pid')} inicio={p.get('started_at')} fin={p.get('ended_at')} cmd={p.get('cmdline')}",
                    raw_event=json.dumps(p, ensure_ascii=False),
                )
            )

    return events


def collect_and_normalize(root_dir: str = "/", telemetry_dir: str = "/var/lib/lab-telemetry") -> list[dict[str, Any]]:
    root = Path(root_dir)
    tdir = Path(telemetry_dir)
    hostname = socket.gethostname()

    ev_logs = normalize_text_logs(root, hostname, start_idx=0)
    ev_tel = normalize_telemetry_artifacts(tdir, hostname, start_idx=len(ev_logs))
    return ev_logs + ev_tel


def main() -> int:
    parser = argparse.ArgumentParser(description="Normalizador central de eventos JSONL")
    parser.add_argument("--root", default="/")
    parser.add_argument("--telemetry-dir", default="/var/lib/lab-telemetry")
    parser.add_argument("--out", default="/var/lib/lab-telemetry/events.jsonl")
    args = parser.parse_args()

    events = collect_and_normalize(args.root, args.telemetry_dir)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    print(json.dumps({"normalized_events": len(events), "out": str(out_path)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
