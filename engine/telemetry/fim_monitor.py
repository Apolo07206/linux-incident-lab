#!/usr/bin/env python3
"""
linux-incident-lab - File Integrity Monitoring (FIM) y detección de Log Tampering (G11)

Vigila archivos sensibles de identidad, persistencia y logs:
  /etc/passwd, /etc/shadow, /etc/group, /etc/gshadow, /etc/sudoers,
  /etc/sudoers.d/, /etc/ssh/, /etc/cron.d/, /etc/crontab,
  /etc/systemd/system/, /var/log/

Detecta:
- Creación, modificación (SHA-256), eliminación
- Cambio de propietario (uid/gid) o permisos (mode_octal)
- Truncamiento o borrado de líneas en bitácoras (size/lines disminuidos o cambio de inodo)
- Discrepancia de timestamps (mtime anterior a ctime o retroceso temporal)
- Comparación contra bóveda externa de respaldo (seal-logs / check-tampering)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_WATCH_PATHS = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/cron.d",
    "/etc/crontab",
    "/etc/systemd/system",
    "/var/log",
]

LOG_TAMPER_TARGETS = [
    "/var/log/auth.log",
    "/var/log/syslog",
    "/var/log/cron.log",
]

MAX_FIM_READ_BYTES = 16 * 1024 * 1024
BINARY_LOG_NAMES = {"lastlog", "wtmp", "btmp", "faillog"}


def _is_safe_regular_file(path: Path, max_bytes: int = MAX_FIM_READ_BYTES) -> bool:
    try:
        st = path.lstat()
        return stat.S_ISREG(st.st_mode) and st.st_size <= max_bytes
    except OSError:
        return False


def sha256_file(path: Path) -> str | None:
    if not _is_safe_regular_file(path):
        return None
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def count_lines(path: Path) -> int | None:
    if path.name in BINARY_LOG_NAMES or not _is_safe_regular_file(path):
        return None
    try:
        with path.open("rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return None


def scan_paths(watch_paths: list[str], root_dir: str = "/") -> dict[str, dict[str, Any]]:
    root = Path(root_dir)
    entries: dict[str, dict[str, Any]] = {}

    def record_file(p: Path) -> None:
        try:
            st = p.lstat()
        except OSError:
            return
        rel = "/" + str(p.relative_to(root)).lstrip("/")
        is_link = stat.S_ISLNK(st.st_mode)
        is_reg = stat.S_ISREG(st.st_mode)
        can_read_content = is_reg and st.st_size <= MAX_FIM_READ_BYTES and p.name not in BINARY_LOG_NAMES
        entries[rel] = {
            "kind": "symlink" if is_link else ("file" if is_reg else "special"),
            "inode": st.st_ino,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mode_octal": oct(stat.S_IMODE(st.st_mode)),
            "mode": stat.filemode(st.st_mode),
            "size": st.st_size,
            "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            "ctime": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat(),
            "mtime_epoch": st.st_mtime,
            "ctime_epoch": st.st_ctime,
            "sha256": sha256_file(p) if can_read_content else None,
            "lines": count_lines(p) if can_read_content and rel.startswith("/var/log") else None,
            "link_target": os.readlink(p) if is_link else None,
        }

    for wp in watch_paths:
        target = root / wp.lstrip("/")
        if not target.exists() and not target.is_symlink():
            continue
        if target.is_file() or target.is_symlink():
            record_file(target)
        elif target.is_dir():
            for cur_root, _, files in os.walk(target):
                cpath = Path(cur_root)
                for fname in sorted(files):
                    record_file(cpath / fname)

    return entries


def build_baseline(watch_paths: list[str], root_dir: str = "/") -> dict[str, Any]:
    return {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "root": root_dir,
        "watch_paths": watch_paths,
        "files": scan_paths(watch_paths, root_dir),
    }


def compare_baseline(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    b_files = baseline.get("files", {})
    c_files = current.get("files", {})
    alerts: list[dict[str, Any]] = []

    for path, meta in c_files.items():
        is_log = path.startswith("/var/log/")
        if path not in b_files:
            alerts.append({
                "event_type": "fim_file_created",
                "severity": "high" if any(k in path for k in ("sudoers", "cron", "systemd", "authorized_keys")) else "medium",
                "file_path": path,
                "details": f"Archivo nuevo detectado por FIM: {path} (mode={meta['mode_octal']}, uid={meta['uid']})",
                "current": meta,
            })
            if meta.get("mtime_epoch", 0) + 60 < meta.get("ctime_epoch", 0):
                alerts.append({
                    "event_type": "fim_timestamp_anomaly",
                    "severity": "high",
                    "file_path": path,
                    "details": f"Discrepancia mtime << ctime (posible timestomping) en {path}: mtime={meta['mtime']} vs ctime={meta['ctime']}",
                })
            continue

        prev = b_files[path]
        if prev.get("uid") != meta.get("uid") or prev.get("gid") != meta.get("gid"):
            alerts.append({
                "event_type": "fim_owner_changed",
                "severity": "high",
                "file_path": path,
                "details": f"Propietario alterado en {path}: {prev.get('uid')}:{prev.get('gid')} -> {meta.get('uid')}:{meta.get('gid')}",
            })
        if prev.get("mode_octal") != meta.get("mode_octal"):
            alerts.append({
                "event_type": "fim_mode_changed",
                "severity": "high",
                "file_path": path,
                "details": f"Permisos alterados en {path}: {prev.get('mode_octal')} -> {meta.get('mode_octal')}",
            })
        if prev.get("inode") != meta.get("inode"):
            alerts.append({
                "event_type": "fim_inode_replaced",
                "severity": "high" if is_log else "medium",
                "file_path": path,
                "details": f"Inodo reemplazado en {path} ({prev.get('inode')} -> {meta.get('inode')}); archivo recreado o sustituido",
            })

        if is_log and prev.get("size") is not None and meta.get("size") < prev.get("size"):
            alerts.append({
                "event_type": "log_truncated_or_shrunk",
                "severity": "critical",
                "file_path": path,
                "details": f"Posible manipulación de log en {path}: tamaño disminuyó {prev.get('size')} -> {meta.get('size')} bytes",
            })
        elif prev.get("sha256") and meta.get("sha256") and prev.get("sha256") != meta.get("sha256") and not is_log:
            alerts.append({
                "event_type": "fim_hash_modified",
                "severity": "high" if any(k in path for k in ("passwd", "shadow", "sudoers", "sshd_config", "systemd")) else "medium",
                "file_path": path,
                "details": f"Contenido modificado (SHA-256) en {path}: {prev['sha256'][:12]} -> {meta['sha256'][:12]}",
            })

        if prev.get("mtime_epoch") is not None and meta.get("mtime_epoch", 0) < prev.get("mtime_epoch"):
            alerts.append({
                "event_type": "fim_timestamp_backdated",
                "severity": "high",
                "file_path": path,
                "details": f"Marca temporal retrocedida en {path}: {prev.get('mtime')} -> {meta.get('mtime')}",
            })

    for path, prev in b_files.items():
        if path not in c_files:
            alerts.append({
                "event_type": "log_file_deleted" if path.startswith("/var/log/") else "fim_file_deleted",
                "severity": "critical" if path.startswith("/var/log/") else "high",
                "file_path": path,
                "details": f"Archivo eliminado respecto al baseline FIM: {path} (tamaño previo={prev.get('size')} bytes)",
            })

    return {
        "baseline_at": baseline.get("captured_at"),
        "checked_at": current.get("captured_at"),
        "alert_count": len(alerts),
        "alerts": alerts,
    }


def seal_logs_vault(vault_dir: str, root_dir: str = "/", targets: list[str] | None = None) -> dict[str, Any]:
    root = Path(root_dir)
    vdir = Path(vault_dir)
    vdir.mkdir(parents=True, exist_ok=True)
    sealed: dict[str, Any] = {}
    for rel_path in targets or LOG_TAMPER_TARGETS:
        src = root / rel_path.lstrip("/")
        if not _is_safe_regular_file(src):
            continue
        raw_lines = src.read_text(encoding="utf-8", errors="replace").splitlines()
        safe_name = rel_path.strip("/").replace("/", "__") + ".sealed"
        vault_copy = vdir / safe_name
        vault_copy.write_text("\n".join(raw_lines) + ("\n" if raw_lines else ""), encoding="utf-8")
        st = src.stat()
        sealed[rel_path] = {
            "vault_copy": str(vault_copy),
            "sha256": sha256_file(src),
            "size": st.st_size,
            "inode": st.st_ino,
            "line_count": len(raw_lines),
            "sealed_at": datetime.now(timezone.utc).isoformat(),
        }
    manifest_path = vdir / "vault_manifest.json"
    manifest_path.write_text(json.dumps(sealed, ensure_ascii=False, indent=2), encoding="utf-8")
    return sealed


def check_log_tampering(vault_dir: str, root_dir: str = "/") -> dict[str, Any]:
    root = Path(root_dir)
    vdir = Path(vault_dir)
    manifest_path = vdir / "vault_manifest.json"
    if not manifest_path.is_file():
        return {"tampering_detected": False, "findings": [], "note": "Sin manifiesto previo de bóveda."}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []

    for rel_path, info in manifest.items():
        cur = root / rel_path.lstrip("/")
        sealed_lines = Path(info["vault_copy"]).read_text(encoding="utf-8", errors="replace").splitlines()
        if not cur.exists():
            findings.append({
                "event_type": "log_deleted_after_seal",
                "severity": "critical",
                "file_path": rel_path,
                "missing_lines_count": len(sealed_lines),
                "missing_lines_sample": sealed_lines[:10],
                "details": f"Bitácora eliminada tras sellado externo: {rel_path} ({len(sealed_lines)} líneas preservadas en bóveda)",
            })
            continue

        cur_lines = cur.read_text(encoding="utf-8", errors="replace").splitlines()
        cur_set = set(cur_lines)
        missing = [ln for ln in sealed_lines if ln not in cur_set]
        st = cur.stat()
        if st.st_size < info["size"] or missing:
            findings.append({
                "event_type": "log_lines_removed_or_truncated",
                "severity": "critical",
                "file_path": rel_path,
                "sealed_size": info["size"],
                "current_size": st.st_size,
                "sealed_inode": info["inode"],
                "current_inode": st.st_ino,
                "missing_lines_count": len(missing),
                "missing_lines_sample": missing[:10],
                "details": (
                    f"Manipulación de {rel_path}: tamaño {info['size']} -> {st.st_size} B, "
                    f"{len(missing)} línea(s) previa(s) eliminada(s) detectada(s) contra bóveda externa"
                ),
            })

    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "tampering_detected": len(findings) > 0,
        "finding_count": len(findings),
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Monitor FIM y detección de Log Tampering G11")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_base = sub.add_parser("baseline", help="Crear baseline FIM")
    p_base.add_argument("--root", default="/")
    p_base.add_argument("--out", required=True)
    p_base.add_argument("--paths", nargs="*", default=DEFAULT_WATCH_PATHS)

    p_chk = sub.add_parser("check", help="Comparar contra baseline FIM")
    p_chk.add_argument("--baseline", required=True)
    p_chk.add_argument("--root", default="/")
    p_chk.add_argument("--out", default="")

    p_seal = sub.add_parser("seal-logs", help="Sellar copia de respaldo externa de bitácoras")
    p_seal.add_argument("--vault", required=True)
    p_seal.add_argument("--root", default="/")

    p_tamper = sub.add_parser("check-tampering", help="Detectar manipulación de bitácoras contra bóveda")
    p_tamper.add_argument("--vault", required=True)
    p_tamper.add_argument("--root", default="/")
    p_tamper.add_argument("--out", default="")

    args = parser.parse_args()
    if args.cmd == "baseline":
        data = build_baseline(args.paths, args.root)
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return 0

    if args.cmd == "check":
        baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        current = build_baseline(baseline.get("watch_paths", DEFAULT_WATCH_PATHS), args.root)
        diff = compare_baseline(baseline, current)
        payload = json.dumps(diff, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(payload, encoding="utf-8")
        else:
            print(payload)
        return 0

    if args.cmd == "seal-logs":
        res = seal_logs_vault(args.vault, args.root)
        print(json.dumps({"sealed_files": list(res.keys())}, ensure_ascii=False))
        return 0

    if args.cmd == "check-tampering":
        res = check_log_tampering(args.vault, args.root)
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
