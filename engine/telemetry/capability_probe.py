#!/usr/bin/env python3
"""
linux-incident-lab - Sonda honesta de capacidades del entorno (Módulo G11)

Comprueba las capacidades reales del kernel/contenedor sin asumir ni inventar
funcionalidades:
- Lee CapEff / CapPrm / CapBnd de /proc/self/status
- Verifica si auditd / auditctl pueden ejecutarse realmente (CAP_AUDIT_CONTROL)
- Verifica disponibilidad de inotify, tcpdump (CAP_NET_RAW), nftables (CAP_NET_ADMIN)
- Determina el modo de telemetría activo: 'auditd_plus_fim' o 'container_restricted_fim_proc'
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Índices de capacidades Linux (linux/capability.h)
CAP_BITS = {
    "CAP_CHOWN": 0,
    "CAP_DAC_OVERRIDE": 1,
    "CAP_FOWNER": 3,
    "CAP_KILL": 5,
    "CAP_SETGID": 6,
    "CAP_SETUID": 7,
    "CAP_NET_ADMIN": 12,
    "CAP_NET_RAW": 13,
    "CAP_SYS_CHROOT": 18,
    "CAP_SYS_PTRACE": 19,
    "CAP_AUDIT_WRITE": 29,
    "CAP_AUDIT_CONTROL": 30,
}


def decode_caps(hex_mask: str) -> list[str]:
    try:
        val = int(hex_mask.strip(), 16)
    except ValueError:
        return []
    return [name for name, bit in CAP_BITS.items() if (val & (1 << bit)) != 0]


def read_proc_capabilities() -> dict[str, list[str]]:
    status_path = Path("/proc/self/status")
    result: dict[str, list[str]] = {"CapEff": [], "CapPrm": [], "CapBnd": []}
    if not status_path.is_file():
        return result
    try:
        for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
            for key in result:
                if line.startswith(f"{key}:"):
                    result[key] = decode_caps(line.split(":", 1)[1])
    except OSError:
        pass
    return result


def probe_auditd(cap_eff: list[str]) -> dict[str, Any]:
    auditctl_bin = shutil.which("auditctl")
    auditd_bin = shutil.which("auditd")
    if not auditctl_bin or not auditd_bin:
        return {
            "available": False,
            "running": False,
            "reason": "Binarios auditd/auditctl no instalados en el contenedor.",
        }
    if "CAP_AUDIT_CONTROL" not in cap_eff:
        return {
            "available": False,
            "running": False,
            "reason": "Contenedor sin CAP_AUDIT_CONTROL (aislamiento --cap-drop=ALL); auditd no puede configurar reglas del kernel.",
        }
    try:
        proc = subprocess.run(
            [auditctl_bin, "-s"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode == 0:
            enabled = "enabled 1" in proc.stdout or "enabled 2" in proc.stdout
            return {
                "available": True,
                "running": enabled,
                "status_raw": proc.stdout.strip(),
                "reason": "auditctl operativo con capacidades del kernel." if enabled else "auditctl responde; demonio aún no habilitado.",
            }
        return {
            "available": False,
            "running": False,
            "reason": proc.stderr.strip() or f"auditctl devolvió código {proc.returncode}",
        }
    except Exception as exc:
        return {"available": False, "running": False, "reason": str(exc)}


def probe_inotify() -> dict[str, Any]:
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        fd = libc.inotify_init1(os.O_NONBLOCK)
        if fd >= 0:
            os.close(fd)
            return {"available": True, "reason": "inotify_init1 operativo en userspace."}
        err = ctypes.get_errno()
        return {"available": False, "reason": f"inotify_init1 falló (errno={err})."}
    except Exception as exc:
        return {"available": False, "reason": str(exc)}


def probe_network_tools(cap_eff: list[str]) -> dict[str, Any]:
    ss_bin = shutil.which("ss")
    ip_bin = shutil.which("ip")
    tcpdump_bin = shutil.which("tcpdump")
    nft_bin = shutil.which("nft")
    return {
        "proc_net_tcp": Path("/proc/net/tcp").is_file(),
        "ss": bool(ss_bin),
        "ip": bool(ip_bin),
        "tcpdump_installed": bool(tcpdump_bin),
        "tcpdump_usable": bool(tcpdump_bin and "CAP_NET_RAW" in cap_eff),
        "nft_installed": bool(nft_bin),
        "nft_usable": bool(nft_bin and "CAP_NET_ADMIN" in cap_eff),
        "limitations": [
            *([] if "CAP_NET_RAW" in cap_eff else ["tcpdump requiere CAP_NET_RAW (deshabilitado en modo aislado por defecto)."]),
            *([] if "CAP_NET_ADMIN" in cap_eff else ["nftables requiere CAP_NET_ADMIN (no concedido en contenedor sin privilegios)."]),
        ],
    }


def collect_capabilities() -> dict[str, Any]:
    caps = read_proc_capabilities()
    audit_info = probe_auditd(caps["CapEff"])
    inotify_info = probe_inotify()
    net_info = probe_network_tools(caps["CapEff"])

    mode = "auditd_plus_fim" if audit_info.get("available") else "container_restricted_fim_proc"
    return {
        "probed_at": datetime.now(timezone.utc).isoformat(),
        "euid": os.geteuid(),
        "telemetry_mode": mode,
        "capabilities": caps,
        "auditd": audit_info,
        "inotify": inotify_info,
        "procfs_readable": Path("/proc/self/stat").is_file(),
        "syslog_socket": Path("/dev/log").is_socket(),
        "network_telemetry": net_info,
        "documented_limitations": [
            *([] if audit_info.get("available") else [audit_info.get("reason", "auditd no disponible")]),
            *net_info.get("limitations", []),
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Sonda honesta de capacidades del entorno G11")
    parser.add_argument("--out", default="", help="Archivo JSON donde guardar el reporte")
    args = parser.parse_args()

    report = collect_capabilities()
    payload = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(payload, encoding="utf-8")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
