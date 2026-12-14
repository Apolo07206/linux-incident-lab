#!/usr/bin/env python3
"""
linux-incident-lab - Colector real de procesos (/proc) y sockets (/proc/net)
para módulos G10 (Ejecución y Persistencia) y G12 (Red y Correlación).

Lee directamente de procfs sin requerir privilegios de kernel elevados:
- PID, PPID, UID, EUID, Usuario, ejecutable (/proc/<PID>/exe), argumentos
  (/proc/<PID>/cmdline), directorio de trabajo (/proc/<PID>/cwd), hora de
  inicio real y árbol padre -> hijos.
- Compara dos snapshots de procesos para registrar procesos iniciados y
  procesos finalizados (hora de finalización).
- Mapea /proc/net/tcp y /proc/net/udp contra /proc/<PID>/fd/socket:[inode]
  cuando el usuario actual tiene visibilidad sobre esos descriptores.
- Inventaria artefactos de persistencia (cron, unidades systemd, authorized_keys,
  sshd_config).
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROC_ROOT = Path("/proc")
CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"]) if hasattr(os, "sysconf") else 100


def get_boot_time_epoch() -> float:
    stat_path = PROC_ROOT / "stat"
    try:
        for line in stat_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("btime "):
                return float(line.split()[1])
    except OSError:
        pass
    return 0.0


def uid_to_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def decode_hex_ipv4(hex_ip: str, hex_port: str) -> tuple[str, int]:
    try:
        ip_int = int(hex_ip, 16)
        ip_str = socket.inet_ntoa(struct.pack("<I", ip_int))
        port = int(hex_port, 16)
        return ip_str, port
    except (ValueError, struct.error):
        return hex_ip, 0


TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


def collect_socket_inodes() -> dict[str, dict[str, Any]]:
    inode_map: dict[str, dict[str, Any]] = {}
    if not PROC_ROOT.is_dir():
        return inode_map
    for entry in PROC_ROOT.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        fd_dir = entry / "fd"
        if not fd_dir.is_dir():
            continue
        try:
            for fd in fd_dir.iterdir():
                try:
                    target = os.readlink(fd)
                    if target.startswith("socket:[") and target.endswith("]"):
                        inode = target[8:-1]
                        inode_map[inode] = {"pid": pid}
                except OSError:
                    continue
        except OSError:
            continue
    return inode_map


def collect_processes() -> list[dict[str, Any]]:
    btime = get_boot_time_epoch()
    procs: list[dict[str, Any]] = []
    if not PROC_ROOT.is_dir():
        return procs

    for entry in sorted(PROC_ROOT.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else 9999999):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            status_text = (entry / "status").read_text(encoding="utf-8", errors="replace")
            stat_text = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        ppid = 0
        uid = -1
        euid = -1
        name = ""
        for line in status_text.splitlines():
            if line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("PPid:"):
                ppid = int(line.split(":", 1)[1].strip() or 0)
            elif line.startswith("Uid:"):
                parts = line.split(":", 1)[1].split()
                if len(parts) >= 2:
                    uid = int(parts[0])
                    euid = int(parts[1])

        start_time_iso = None
        try:
            rparen = stat_text.rfind(")")
            after = stat_text[rparen + 2 :].split()
            start_ticks = int(after[19])
            if btime > 0 and CLK_TCK > 0:
                start_epoch = btime + (start_ticks / CLK_TCK)
                start_time_iso = datetime.fromtimestamp(start_epoch, tz=timezone.utc).isoformat()
        except (ValueError, IndexError):
            pass

        try:
            raw_cmd = (entry / "cmdline").read_bytes()
            args = [a.decode("utf-8", errors="replace") for a in raw_cmd.split(b"\x00") if a]
            cmdline = " ".join(args)
        except OSError:
            args = []
            cmdline = ""

        try:
            exe = os.readlink(entry / "exe")
        except OSError:
            exe = None

        try:
            cwd = os.readlink(entry / "cwd")
        except OSError:
            cwd = None

        procs.append({
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "euid": euid,
            "user": uid_to_name(uid) if uid >= 0 else "unknown",
            "comm": name,
            "exe": exe,
            "cmdline": cmdline or f"[{name}]",
            "args": args,
            "cwd": cwd,
            "started_at": start_time_iso,
        })

    return procs


def build_process_tree(procs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_pid = {p["pid"]: {**p, "children": []} for p in procs}
    roots: list[dict[str, Any]] = []
    for p in by_pid.values():
        parent = by_pid.get(p["ppid"])
        if parent and p["pid"] != p["ppid"]:
            parent["children"].append(p)
        else:
            roots.append(p)
    return roots


def collect_network_connections(procs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    inode_map = collect_socket_inodes()
    proc_by_pid = {p["pid"]: p for p in procs}
    connections: list[dict[str, Any]] = []

    for proto, proc_file in (("tcp", PROC_ROOT / "net" / "tcp"), ("udp", PROC_ROOT / "net" / "udp")):
        if not proc_file.is_file():
            continue
        try:
            lines = proc_file.read_text(encoding="utf-8", errors="replace").splitlines()[1:]
        except OSError:
            continue
        for raw in lines:
            cols = raw.split()
            if len(cols) < 10:
                continue
            local_hex, rem_hex, state_hex = cols[1], cols[2], cols[3]
            uid = int(cols[7]) if cols[7].isdigit() else -1
            inode = cols[9]
            l_ip, l_port = decode_hex_ipv4(*local_hex.split(":"))
            r_ip, r_port = decode_hex_ipv4(*rem_hex.split(":"))
            state = TCP_STATES.get(state_hex.upper(), state_hex)
            pid = inode_map.get(inode, {}).get("pid")
            pinfo = proc_by_pid.get(pid) if pid is not None else None
            connections.append({
                "proto": proto,
                "local_ip": l_ip,
                "local_port": l_port,
                "remote_ip": r_ip,
                "remote_port": r_port,
                "state": state,
                "uid": uid,
                "user": uid_to_name(uid) if uid >= 0 else "unknown",
                "inode": inode,
                "pid": pid,
                "process": pinfo.get("comm") if pinfo else None,
                "cmdline": pinfo.get("cmdline") if pinfo else None,
            })

    return connections


def inspect_persistence(root_dir: str = "/") -> dict[str, Any]:
    root = Path(root_dir)
    cron_jobs: list[dict[str, Any]] = []
    for d in (root / "etc" / "cron.d", root / "var" / "spool" / "cron" / "crontabs"):
        if d.is_dir():
            try:
                for f in sorted(d.iterdir()):
                    if f.is_file() and not f.name.startswith("."):
                        cron_jobs.append({
                            "path": "/" + str(f.relative_to(root)).lstrip("/"),
                            "content": f.read_text(encoding="utf-8", errors="replace").splitlines(),
                        })
            except OSError:
                pass

    ssh_keys: list[dict[str, Any]] = []
    for base in (root / "home", root / "var" / "backups", root / "root"):
        if not base.is_dir():
            continue
        candidates = [base / ".ssh" / "authorized_keys"]
        if base.name == "home":
            try:
                candidates = [u / ".ssh" / "authorized_keys" for u in base.iterdir() if u.is_dir()]
            except OSError:
                candidates = []
        for ak in candidates:
            if ak.is_file():
                try:
                    lines = [ln.strip() for ln in ak.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip() and not ln.startswith("#")]
                    ssh_keys.append({
                        "path": "/" + str(ak.relative_to(root)).lstrip("/"),
                        "key_count": len(lines),
                        "entries": lines,
                    })
                except OSError:
                    pass

    services: list[dict[str, Any]] = []
    svc_dir = root / "etc" / "systemd" / "system"
    wants_dir = svc_dir / "multi-user.target.wants"
    if svc_dir.is_dir():
        try:
            for f in sorted(svc_dir.glob("*.service")):
                services.append({
                    "unit": f.name,
                    "path": "/" + str(f.relative_to(root)).lstrip("/"),
                    "enabled": (wants_dir / f.name).exists(),
                })
        except OSError:
            pass

    return {
        "cron_jobs": cron_jobs,
        "ssh_authorized_keys": ssh_keys,
        "systemd_units": services,
    }


def diff_process_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    b_map = {(p["pid"], p.get("started_at")): p for p in before.get("processes", [])}
    a_map = {(p["pid"], p.get("started_at")): p for p in after.get("processes", [])}
    ended_at = after.get("captured_at")

    started = [p for k, p in a_map.items() if k not in b_map]
    finished = [{**p, "ended_at": ended_at} for k, p in b_map.items() if k not in a_map]

    return {
        "before_at": before.get("captured_at"),
        "after_at": ended_at,
        "started_processes": started,
        "finished_processes": finished,
    }


def collect_full_snapshot(root_dir: str = "/") -> dict[str, Any]:
    procs = collect_processes()
    conns = collect_network_connections(procs)
    persistence = inspect_persistence(root_dir)
    return {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "process_count": len(procs),
        "processes": procs,
        "process_tree": build_process_tree(procs),
        "network_connections": conns,
        "persistence": persistence,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Colector real de procesos y red (/proc)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("snapshot", help="Capturar procesos, árbol, conexiones y persistencia")
    p_snap.add_argument("--root", default="/")
    p_snap.add_argument("--out", default="")

    p_diff = sub.add_parser("diff", help="Detectar procesos iniciados y finalizados entre snapshots")
    p_diff.add_argument("--before", required=True)
    p_diff.add_argument("--after", required=True)
    p_diff.add_argument("--out", default="")

    args = parser.parse_args()
    if args.cmd == "snapshot":
        snap = collect_full_snapshot(args.root)
        payload = json.dumps(snap, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(payload, encoding="utf-8")
        else:
            print(payload)
        return 0

    if args.cmd == "diff":
        b = json.loads(Path(args.before).read_text(encoding="utf-8"))
        a = json.loads(Path(args.after).read_text(encoding="utf-8"))
        res = diff_process_snapshots(b, a)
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
