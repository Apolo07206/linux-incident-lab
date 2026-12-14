#!/usr/bin/env python3
"""
linux-incident-lab - Auditoría de Identidad, Cuentas y Autenticación (Módulo G9)

Funcionalidades reales:
1. Toma snapshots de integridad de cuentas y privilegios:
   /etc/passwd, /etc/shadow, /etc/group, /etc/gshadow, /etc/sudoers, /etc/sudoers.d/*
2. Compara un baseline previo contra el estado actual detectando:
   - Usuarios creados o eliminados
   - Cambios de UID / GID / cuentas con UID 0
   - Cambios de shell o shells interactivos en cuentas de sistema
   - Cambios de directorio HOME
   - Cambios de contraseña o estado bloqueado/desbloqueado (/etc/shadow)
   - Altas/bajas en grupos privilegiados (sudo, adm, wheel, shadow, docker)
   - Reglas sudoers nuevas, modificadas o peligrosas (NOPASSWD, ALL)
3. Correlaciona eventos reales y sintéticos de autenticación SSH / sudo / su
   en /var/log/auth.log y /var/log/journal-sim/ssh.service.log.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PRIVILEGED_GROUPS = {"root", "sudo", "wheel", "adm", "shadow", "docker", "staff", "disk"}
INTERACTIVE_SHELLS = {"/bin/bash", "/bin/sh", "/bin/zsh", "/bin/dash", "/usr/bin/bash", "/usr/bin/sh"}
EXPECTED_INTERACTIVE_USERS = {"root", "auditor"}


def sha256_file(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def stat_meta(path: Path) -> dict[str, Any]:
    try:
        st = path.stat()
        return {
            "exists": True,
            "mode": stat.filemode(st.st_mode),
            "mode_octal": oct(stat.S_IMODE(st.st_mode)),
            "uid": st.st_uid,
            "gid": st.st_gid,
            "size": st.st_size,
            "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            "ctime": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat(),
            "sha256": sha256_file(path),
        }
    except OSError as exc:
        return {"exists": False, "error": str(exc)}


def parse_passwd(path: Path) -> dict[str, dict[str, Any]]:
    users: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return users
    try:
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 7:
                continue
            users[parts[0]] = {
                "name": parts[0],
                "uid": int(parts[2]) if parts[2].isdigit() else -1,
                "gid": int(parts[3]) if parts[3].isdigit() else -1,
                "gecos": parts[4],
                "home": parts[5],
                "shell": parts[6],
            }
    except OSError:
        pass
    return users


def parse_shadow(path: Path) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return entries
    try:
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 3:
                continue
            pwd_field = parts[1]
            if pwd_field in ("*", "!", "!!", "*LK*"):
                state = "locked_or_disabled"
            elif pwd_field.startswith("!") or pwd_field.startswith("*"):
                state = "locked"
            elif pwd_field == "":
                state = "empty_password"
            else:
                state = "password_set"
            entries[parts[0]] = {
                "state": state,
                "hash_digest": hashlib.sha256(pwd_field.encode("utf-8")).hexdigest()[:16],
                "last_change_days": parts[2],
            }
    except OSError:
        # Sin privilegios de lectura (p. ej. usuario auditor): reportar honestamente
        return {}
    return entries


def parse_group(path: Path) -> dict[str, dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return groups
    try:
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 4:
                continue
            members = sorted([m for m in parts[3].split(",") if m])
            groups[parts[0]] = {
                "name": parts[0],
                "gid": int(parts[2]) if parts[2].isdigit() else -1,
                "members": members,
            }
    except OSError:
        pass
    return groups


def inspect_sudoers(root: Path) -> dict[str, Any]:
    sudoers_main = root / "etc" / "sudoers"
    sudoers_dir = root / "etc" / "sudoers.d"
    files: dict[str, Any] = {}
    findings: list[dict[str, Any]] = []

    candidates: list[Path] = []
    if sudoers_main.exists():
        candidates.append(sudoers_main)
    if sudoers_dir.is_dir():
        try:
            for item in sorted(sudoers_dir.iterdir()):
                if item.is_file() and item.name != "README":
                    candidates.append(item)
        except OSError:
            pass

    for p in candidates:
        rel = "/" + str(p.relative_to(root)).lstrip("/")
        meta = stat_meta(p)
        files[rel] = meta
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
            for lineno, raw in enumerate(text.splitlines(), start=1):
                line = raw.strip()
                if not line or line.startswith("#") or line.startswith("Defaults"):
                    continue
                if "NOPASSWD" in line or re.search(r"\bALL\s*=\s*\(", line):
                    findings.append({
                        "file": rel,
                        "line": lineno,
                        "rule": line,
                        "risk": "high" if "NOPASSWD" in line and "ALL" in line else "medium",
                    })
        except OSError:
            # Archivo con permisos 0440 no legible por usuario sin privilegios
            pass

    return {"files": files, "risky_rules": findings}


def collect_identity_snapshot(root_dir: str = "/") -> dict[str, Any]:
    root = Path(root_dir)
    watched = [
        root / "etc" / "passwd",
        root / "etc" / "shadow",
        root / "etc" / "group",
        root / "etc" / "gshadow",
        root / "etc" / "sudoers",
    ]
    file_states = {"/" + str(p.relative_to(root)).lstrip("/"): stat_meta(p) for p in watched}
    sudoers_info = inspect_sudoers(root)
    file_states.update(sudoers_info["files"])

    users = parse_passwd(root / "etc" / "passwd")
    shadow = parse_shadow(root / "etc" / "shadow")
    groups = parse_group(root / "etc" / "group")

    return {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "root": str(root),
        "files": file_states,
        "users": users,
        "shadow": shadow,
        "shadow_readable": bool(shadow),
        "groups": groups,
        "sudoers_risky_rules": sudoers_info["risky_rules"],
    }


def diff_identity_snapshots(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    anomalies: list[dict[str, Any]] = []

    b_users = baseline.get("users", {})
    c_users = current.get("users", {})

    for uname, info in c_users.items():
        if uname not in b_users:
            anomalies.append({
                "type": "user_created",
                "severity": "high" if info.get("uid") == 0 or info.get("shell") in INTERACTIVE_SHELLS else "medium",
                "user": uname,
                "uid": info.get("uid"),
                "details": f"Usuario creado: {uname} (uid={info.get('uid')}, gid={info.get('gid')}, shell={info.get('shell')}, home={info.get('home')})",
            })
        else:
            prev = b_users[uname]
            if prev.get("uid") != info.get("uid"):
                anomalies.append({
                    "type": "uid_changed",
                    "severity": "critical" if info.get("uid") == 0 else "high",
                    "user": uname,
                    "uid": info.get("uid"),
                    "details": f"UID cambiado para {uname}: {prev.get('uid')} -> {info.get('uid')}",
                })
            if prev.get("gid") != info.get("gid"):
                anomalies.append({
                    "type": "gid_changed",
                    "severity": "high",
                    "user": uname,
                    "uid": info.get("uid"),
                    "details": f"GID cambiado para {uname}: {prev.get('gid')} -> {info.get('gid')}",
                })
            if prev.get("shell") != info.get("shell"):
                anomalies.append({
                    "type": "shell_changed",
                    "severity": "high" if info.get("shell") in INTERACTIVE_SHELLS else "medium",
                    "user": uname,
                    "uid": info.get("uid"),
                    "details": f"Shell modificado para {uname}: {prev.get('shell')} -> {info.get('shell')}",
                })
            if prev.get("home") != info.get("home"):
                anomalies.append({
                    "type": "home_changed",
                    "severity": "medium",
                    "user": uname,
                    "uid": info.get("uid"),
                    "details": f"HOME modificado para {uname}: {prev.get('home')} -> {info.get('home')}",
                })

        if info.get("uid") == 0 and uname != "root":
            anomalies.append({
                "type": "uid_zero_account",
                "severity": "critical",
                "user": uname,
                "uid": 0,
                "details": f"Cuenta no-root con UID=0 detectada: {uname}",
            })
        if info.get("uid", -1) not in (0, -1) and info.get("uid", 1000) < 1000 and uname not in EXPECTED_INTERACTIVE_USERS:
            if info.get("shell") in INTERACTIVE_SHELLS and uname not in b_users:
                anomalies.append({
                    "type": "unexpected_interactive_system_shell",
                    "severity": "high",
                    "user": uname,
                    "uid": info.get("uid"),
                    "details": f"Cuenta técnica {uname} con shell interactivo {info.get('shell')}",
                })

    for uname in b_users:
        if uname not in c_users:
            anomalies.append({
                "type": "user_deleted",
                "severity": "medium",
                "user": uname,
                "details": f"Usuario eliminado respecto al baseline: {uname}",
            })

    b_shadow = baseline.get("shadow", {})
    c_shadow = current.get("shadow", {})
    if b_shadow and c_shadow:
        for uname, sinfo in c_shadow.items():
            if uname not in b_shadow:
                if sinfo.get("state") == "empty_password":
                    anomalies.append({
                        "type": "empty_password_account",
                        "severity": "critical",
                        "user": uname,
                        "details": f"Cuenta {uname} creada sin contraseña en /etc/shadow",
                    })
                continue
            prev_s = b_shadow[uname]
            if prev_s.get("state") != sinfo.get("state"):
                anomalies.append({
                    "type": "account_lock_state_changed",
                    "severity": "high" if sinfo.get("state") == "password_set" else "medium",
                    "user": uname,
                    "details": f"Estado de contraseña/bloqueo de {uname} cambió: {prev_s.get('state')} -> {sinfo.get('state')}",
                })
            elif prev_s.get("hash_digest") != sinfo.get("hash_digest"):
                anomalies.append({
                    "type": "password_changed",
                    "severity": "medium",
                    "user": uname,
                    "details": f"Hash de contraseña actualizado en /etc/shadow para {uname}",
                })

    b_groups = baseline.get("groups", {})
    c_groups = current.get("groups", {})
    for gname, ginfo in c_groups.items():
        if gname not in b_groups:
            anomalies.append({
                "type": "group_created",
                "severity": "medium",
                "details": f"Grupo creado: {gname} (gid={ginfo.get('gid')}, miembros={ginfo.get('members')})",
            })
            continue
        prev_m = set(b_groups[gname].get("members", []))
        curr_m = set(ginfo.get("members", []))
        added = sorted(curr_m - prev_m)
        removed = sorted(prev_m - curr_m)
        if added:
            anomalies.append({
                "type": "group_member_added",
                "severity": "high" if gname in PRIVILEGED_GROUPS else "medium",
                "details": f"Miembros añadidos al grupo '{gname}': {', '.join(added)}",
            })
        if removed:
            anomalies.append({
                "type": "group_member_removed",
                "severity": "medium",
                "details": f"Miembros retirados del grupo '{gname}': {', '.join(removed)}",
            })

    b_files = baseline.get("files", {})
    c_files = current.get("files", {})
    for fpath, fmeta in c_files.items():
        if fpath not in b_files:
            anomalies.append({
                "type": "identity_file_created",
                "severity": "high" if "sudoers" in fpath else "medium",
                "file_path": fpath,
                "details": f"Archivo de identidad/privilegios creado: {fpath}",
            })
        else:
            prev_f = b_files[fpath]
            if prev_f.get("sha256") and fmeta.get("sha256") and prev_f.get("sha256") != fmeta.get("sha256"):
                anomalies.append({
                    "type": "identity_file_modified",
                    "severity": "high" if "sudoers" in fpath or "shadow" in fpath else "medium",
                    "file_path": fpath,
                    "details": f"Hash modificado en {fpath}: {prev_f.get('sha256')[:12]} -> {fmeta.get('sha256')[:12]}",
                })
            if prev_f.get("mode_octal") != fmeta.get("mode_octal"):
                anomalies.append({
                    "type": "identity_file_mode_changed",
                    "severity": "high",
                    "file_path": fpath,
                    "details": f"Permisos alterados en {fpath}: {prev_f.get('mode_octal')} -> {fmeta.get('mode_octal')}",
                })

    for fpath in b_files:
        if fpath not in c_files:
            anomalies.append({
                "type": "identity_file_deleted",
                "severity": "high",
                "file_path": fpath,
                "details": f"Archivo de identidad/privilegios eliminado: {fpath}",
            })

    for r in current.get("sudoers_risky_rules", []):
        anomalies.append({
            "type": "sudoers_elevated_rule",
            "severity": r["risk"],
            "file_path": r["file"],
            "details": f"Regla sudo detectada en {r['file']}:{r['line']} -> {r['rule']}",
        })

    return {
        "baseline_at": baseline.get("captured_at"),
        "compared_at": current.get("captured_at"),
        "shadow_verified": bool(b_shadow and c_shadow),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
    }


SSH_ACCEPT_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[(\d+)\]:\s+Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
SSH_FAIL_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[(\d+)\]:\s+Failed\s+(\S+)\s+for\s+(invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
SSH_INVALID_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[(\d+)\]:\s+Invalid user\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
SUDO_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sudo(?:\[(\d+)\])?:\s+(\S+)\s+:.*TTY=(\S+)\s+;\s+PWD=(\S+)\s+;\s+USER=(\S+)\s+;\s+COMMAND=(.+)$"
)
SU_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+su\[(\d+)\]:\s+\(to\s+(\S+)\)\s+(\S+)\s+on\s+(\S+)"
)


def correlate_auth_logs(auth_log_path: str = "/var/log/auth.log") -> dict[str, Any]:
    p = Path(auth_log_path)
    if not p.is_file():
        return {"events": [], "ip_summary": {}, "brute_force_suspects": [], "post_auth_escalations": []}

    events: list[dict[str, Any]] = []
    ip_stats: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "failed": 0,
        "accepted": 0,
        "invalid_users": set(),
        "target_users": set(),
        "pids": set(),
    })
    escalations: list[dict[str, Any]] = []

    for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        provenance = "synthetic_event" if "MockFingerprint" in line or "[SYNTH]" in line else "real_telemetry"

        if m := SSH_ACCEPT_RE.match(line):
            ts, host, pid, method, user, ip, port = m.groups()
            ip_stats[ip]["accepted"] += 1
            ip_stats[ip]["target_users"].add(user)
            ip_stats[ip]["pids"].add(int(pid))
            events.append({
                "timestamp": ts,
                "host": host,
                "pid": int(pid),
                "event": "ssh_accepted",
                "method": method,
                "user": user,
                "src_ip": ip,
                "src_port": int(port),
                "provenance": provenance,
                "raw": line,
            })
        elif m := SSH_FAIL_RE.match(line):
            ts, host, pid, method, invalid_kw, user, ip, port = m.groups()
            ip_stats[ip]["failed"] += 1
            ip_stats[ip]["target_users"].add(user)
            if invalid_kw:
                ip_stats[ip]["invalid_users"].add(user)
            ip_stats[ip]["pids"].add(int(pid))
            events.append({
                "timestamp": ts,
                "host": host,
                "pid": int(pid),
                "event": "ssh_failed",
                "method": method,
                "invalid_user": bool(invalid_kw),
                "user": user,
                "src_ip": ip,
                "src_port": int(port),
                "provenance": provenance,
                "raw": line,
            })
        elif m := SSH_INVALID_RE.match(line):
            ts, host, pid, user, ip, port = m.groups()
            ip_stats[ip]["failed"] += 1
            ip_stats[ip]["invalid_users"].add(user)
            ip_stats[ip]["target_users"].add(user)
            ip_stats[ip]["pids"].add(int(pid))
            events.append({
                "timestamp": ts,
                "host": host,
                "pid": int(pid),
                "event": "ssh_invalid_user",
                "user": user,
                "src_ip": ip,
                "src_port": int(port),
                "provenance": provenance,
                "raw": line,
            })
        elif m := SUDO_RE.match(line):
            ts, host, pid, actor, tty, pwd, target_user, cmd = m.groups()
            item = {
                "timestamp": ts,
                "host": host,
                "pid": int(pid) if pid else None,
                "event": "sudo_exec",
                "user": actor,
                "target_user": target_user,
                "tty": tty,
                "pwd": pwd,
                "command": cmd.strip(),
                "provenance": provenance,
                "raw": line,
            }
            events.append(item)
            escalations.append(item)
        elif m := SU_RE.match(line):
            ts, host, pid, target_user, actor, tty = m.groups()
            item = {
                "timestamp": ts,
                "host": host,
                "pid": int(pid),
                "event": "su_switch",
                "user": actor,
                "target_user": target_user,
                "tty": tty,
                "provenance": provenance,
                "raw": line,
            }
            events.append(item)
            escalations.append(item)

    ip_summary = {
        ip: {
            "failed": data["failed"],
            "accepted": data["accepted"],
            "invalid_users": sorted(data["invalid_users"]),
            "target_users": sorted(data["target_users"]),
            "pids": sorted(data["pids"]),
        }
        for ip, data in ip_stats.items()
    }
    suspects = [
        {"src_ip": ip, **summary}
        for ip, summary in ip_summary.items()
        if summary["failed"] >= 3
    ]
    return {
        "events": events,
        "ip_summary": ip_summary,
        "brute_force_suspects": suspects,
        "post_auth_escalations": escalations,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Auditoría de identidad y autenticación G9")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("snapshot", help="Capturar baseline de cuentas y sudoers")
    p_snap.add_argument("--root", default="/")
    p_snap.add_argument("--out", required=True)

    p_diff = sub.add_parser("diff", help="Comparar estado actual contra baseline")
    p_diff.add_argument("--baseline", required=True)
    p_diff.add_argument("--root", default="/")
    p_diff.add_argument("--out", default="")

    p_auth = sub.add_parser("correlate-auth", help="Correlacionar autenticación SSH y escaladas")
    p_auth.add_argument("--auth-log", default="/var/log/auth.log")
    p_auth.add_argument("--out", default="")

    args = parser.parse_args()
    if args.cmd == "snapshot":
        snap = collect_identity_snapshot(args.root)
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(snap, ensure_ascii=False, indent=2), encoding="utf-8")
        return 0

    if args.cmd == "diff":
        baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        current = collect_identity_snapshot(args.root)
        res = diff_identity_snapshots(baseline, current)
        payload = json.dumps(res, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(payload, encoding="utf-8")
        else:
            print(payload)
        return 0

    if args.cmd == "correlate-auth":
        res = correlate_auth_logs(args.auth_log)
        payload = json.dumps(res, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(payload, encoding="utf-8")
        else:
            print(payload)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
