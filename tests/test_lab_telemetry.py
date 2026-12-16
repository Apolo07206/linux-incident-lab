#!/usr/bin/env python3
"""
Pruebas funcionales y de regresión reales para linux-incident-lab (G1-G12).

Ejecuta validaciones reales sobre:
1. capability_probe.py contra /proc/self/status y libc inotify_init1
2. identity_audit.py sobre raíz aislada temporal (passwd, shadow, group, sudoers.d, auth.log)
3. proc_net_collector.py contra /proc real con proceso hijo real y par TCP real en 127.0.0.1
4. fim_monitor.py (baseline, modificaciones, permisos, timestomping, bóveda sellada y log tampering)
5. event_normalizer.py + correlator.py (procedencia real_execution / real_telemetry / synthetic_event y pivotes)
6. run_pipeline.py pre-scenario y post-scenario de extremo a extremo en directorio aislado
7. scenario_generator.sh + cleanup.sh sobre facil, medio, dificil, experto y storylines A..E
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
TEL_DIR = ROOT_DIR / "engine" / "telemetry"
sys.path.insert(0, str(TEL_DIR))

from capability_probe import collect_capabilities  # noqa: E402
from correlator import correlate_events  # noqa: E402
from event_normalizer import collect_and_normalize, detect_log_provenance  # noqa: E402
from fim_monitor import (  # noqa: E402
    build_baseline,
    check_log_tampering,
    compare_baseline,
    seal_logs_vault,
)
from identity_audit import (  # noqa: E402
    collect_identity_snapshot,
    correlate_auth_logs,
    diff_identity_snapshots,
)
from proc_net_collector import (  # noqa: E402
    collect_full_snapshot,
    diff_process_snapshots,
)
from run_pipeline import run_post, run_pre  # noqa: E402


class LabTelemetryTests(unittest.TestCase):
    def test_01_capability_probe_honest(self) -> None:
        caps = collect_capabilities()
        self.assertIn(caps["telemetry_mode"], ("auditd_plus_fim", "container_restricted_fim_proc"))
        self.assertIn("capabilities", caps)
        self.assertIn("CapEff", caps["capabilities"])
        self.assertTrue(caps["procfs_readable"])
        self.assertIn("network_telemetry", caps)

    def test_02_identity_audit_real_diff_and_auth_correlation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc" / "sudoers.d").mkdir(parents=True)
            (root / "var" / "log").mkdir(parents=True)

            (root / "etc" / "passwd").write_text(
                "root:x:0:0:root:/root:/bin/bash\nauditor:x:1000:1000::/home/auditor:/bin/bash\nbackup:x:34:34::/var/backups:/usr/sbin/nologin\n",
                encoding="utf-8",
            )
            (root / "etc" / "shadow").write_text(
                "root:!:19000:0:99999:7:::\nauditor:$y$hash:19000:0:99999:7:::\nbackup:!:19000:0:99999:7:::\n",
                encoding="utf-8",
            )
            (root / "etc" / "group").write_text(
                "root:x:0:\nadm:x:4:\nsudo:x:27:\nauditor:x:1000:\n",
                encoding="utf-8",
            )
            (root / "etc" / "sudoers").write_text("root ALL=(ALL:ALL) ALL\n", encoding="utf-8")

            base = collect_identity_snapshot(str(root))

            # Simular mutaciones reales: nuevo usuario UID 0, shell/home cambiados, desbloqueo, grupo sudo, regla NOPASSWD
            (root / "etc" / "passwd").write_text(
                "root:x:0:0:root:/root:/bin/bash\n"
                "auditor:x:1000:1000::/home/auditor:/bin/bash\n"
                "backup:x:34:34::/var/tmp/bkp_home:/bin/sh\n"
                "svc_ops:x:0:0::/home/svc_ops:/bin/bash\n",
                encoding="utf-8",
            )
            (root / "etc" / "shadow").write_text(
                "root:!:19000:0:99999:7:::\n"
                "auditor:$y$hash:19000:0:99999:7:::\n"
                "backup:$y$unlocked:19500:0:99999:7:::\n"
                "svc_ops:$y$new:19500:0:99999:7:::\n",
                encoding="utf-8",
            )
            (root / "etc" / "group").write_text(
                "root:x:0:\nadm:x:4:svc_ops\nsudo:x:27:svc_ops\nauditor:x:1000:\n",
                encoding="utf-8",
            )
            (root / "etc" / "sudoers.d" / "94-svc_ops").write_text(
                "svc_ops ALL=(root) NOPASSWD: /usr/bin/id\n",
                encoding="utf-8",
            )

            cur = collect_identity_snapshot(str(root))
            diff = diff_identity_snapshots(base, cur)
            types = {a["type"] for a in diff["anomalies"]}

            self.assertIn("user_created", types)
            self.assertIn("uid_zero_account", types)
            self.assertIn("shell_changed", types)
            self.assertIn("home_changed", types)
            self.assertIn("account_lock_state_changed", types)
            self.assertIn("group_member_added", types)
            self.assertIn("identity_file_created", types)
            self.assertIn("sudoers_elevated_rule", types)

            auth_log = root / "var" / "log" / "auth.log"
            auth_log.write_text(
                "Dec 13 10:00:01 srv-ops-01 sshd[401]: Failed password for invalid user admin from 127.0.0.1 port 41001 ssh2\n"
                "Dec 13 10:00:02 srv-ops-01 sshd[402]: Failed password for invalid user admin from 127.0.0.1 port 41002 ssh2\n"
                "Dec 13 10:00:03 srv-ops-01 sshd[403]: Failed password for invalid user admin from 127.0.0.1 port 41003 ssh2\n"
                "Dec 13 10:00:04 srv-ops-01 sshd[404]: Accepted publickey for svc_ops from 127.0.0.1 port 41004 ssh2: ED25519 SHA256:RealKey\n"
                "Dec 13 10:00:05 srv-ops-01 sudo:   svc_ops : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id\n",
                encoding="utf-8",
            )
            corr = correlate_auth_logs(str(auth_log))
            self.assertEqual(len(corr["brute_force_suspects"]), 1)
            self.assertEqual(corr["brute_force_suspects"][0]["src_ip"], "127.0.0.1")
            self.assertEqual(len(corr["post_auth_escalations"]), 1)

    def test_03_proc_and_loopback_socket_real_telemetry(self) -> None:
        # Abrir socket LISTEN y cliente ESTABLISHED reales en 127.0.0.1 + subproceso transitorio real
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli.connect(("127.0.0.1", port))
        accepted, _ = srv.accept()

        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
        try:
            snap_before = collect_full_snapshot(str(ROOT_DIR))
            pids = {p["pid"]: p for p in snap_before["processes"]}
            self.assertIn(os.getpid(), pids)
            self.assertIn(child.pid, pids)
            self.assertEqual(pids[child.pid]["ppid"], os.getpid())
            self.assertIsNotNone(pids[child.pid]["started_at"])

            # Verificar mapeo real /proc/net/tcp -> PID propio
            matching_conns = [
                c
                for c in snap_before["network_connections"]
                if c["proto"] == "tcp"
                and (c["local_port"] == port or c["remote_port"] == port)
            ]
            states = {c["state"] for c in matching_conns}
            self.assertIn("LISTEN", states)
            self.assertIn("ESTABLISHED", states)
            self.assertTrue(any(c["pid"] == os.getpid() for c in matching_conns))

            # Finalizar proceso hijo y verificar finished_processes con ended_at
            child.terminate()
            child.wait(timeout=5)
            time.sleep(0.05)
            snap_after = collect_full_snapshot(str(ROOT_DIR))
            pdiff = diff_process_snapshots(snap_before, snap_after)
            finished_pids = {p["pid"] for p in pdiff["finished_processes"]}
            self.assertIn(child.pid, finished_pids)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)
            accepted.close()
            cli.close()
            srv.close()

    def test_04_fim_and_log_tampering_vault(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault = root / "vault"
            (root / "etc" / "cron.d").mkdir(parents=True)
            (root / "var" / "log").mkdir(parents=True)

            cron_f = root / "etc" / "cron.d" / "job1"
            cron_f.write_text("* * * * * root /bin/true\n", encoding="utf-8")
            auth_f = root / "var" / "log" / "auth.log"
            auth_f.write_text(
                "Dec 13 10:00:00 srv-ops-01 sshd[10]: Accepted publickey for svc_ops from 127.0.0.1 port 50000 ssh2\n"
                "Dec 13 10:00:01 srv-ops-01 sudo: svc_ops : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow\n",
                encoding="utf-8",
            )
            syslog_f = root / "var" / "log" / "syslog"
            syslog_f.write_text("Dec 13 10:00:00 srv-ops-01 systemd[1]: Started lab.\n", encoding="utf-8")
            cron_log = root / "var" / "log" / "cron.log"
            cron_log.write_text("Dec 13 10:00:00 srv-ops-01 CRON[20]: (root) CMD (/bin/true)\n", encoding="utf-8")

            base = build_baseline(["/etc/cron.d", "/var/log"], str(root))
            seal_logs_vault(str(vault), str(root))

            # Manipulación: modificar cron, eliminar línea incriminatoria de auth.log, truncar cron.log, backdate mtime
            cron_f.write_text("* * * * * root /tmp/x\n", encoding="utf-8")
            auth_f.write_text(
                "Dec 13 10:00:00 srv-ops-01 sshd[10]: Accepted publickey for svc_ops from 127.0.0.1 port 50000 ssh2\n",
                encoding="utf-8",
            )
            os.chmod(auth_f, 0o600)
            os.utime(auth_f, (1700000000, 1700000000))
            cron_log.write_text("", encoding="utf-8")

            cur = build_baseline(["/etc/cron.d", "/var/log"], str(root))
            fim_diff = compare_baseline(base, cur)
            fim_types = {a["event_type"] for a in fim_diff["alerts"]}
            self.assertIn("fim_hash_modified", fim_types)
            self.assertIn("fim_mode_changed", fim_types)
            self.assertIn("fim_timestamp_backdated", fim_types)
            self.assertIn("log_truncated_or_shrunk", fim_types)

            tamper = check_log_tampering(str(vault), str(root))
            self.assertTrue(tamper["tampering_detected"])
            self.assertGreaterEqual(tamper["finding_count"], 2)
            auth_finding = next(f for f in tamper["findings"] if f["file_path"] == "/var/log/auth.log")
            self.assertEqual(auth_finding["missing_lines_count"], 1)

    def test_05_pipeline_normalization_provenance_and_correlation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fs"
            tdir = Path(tmp) / "telemetry"
            (root / "etc" / "sudoers.d").mkdir(parents=True)
            (root / "var" / "log" / "journal-sim").mkdir(parents=True)
            (root / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
            (root / "etc" / "group").write_text("root:x:0:\n", encoding="utf-8")
            (root / "var" / "log" / "auth.log").write_text("", encoding="utf-8")
            (root / "var" / "log" / "syslog").write_text("", encoding="utf-8")
            (root / "var" / "log" / "cron.log").write_text("", encoding="utf-8")

            pre = run_pre(str(root), str(tdir))
            self.assertEqual(pre["phase"], "pre-scenario")

            # Cambios post-pre: nueva cuenta + sudoers + evento real y sintético
            (root / "etc" / "passwd").write_text(
                "root:x:0:0:root:/root:/bin/bash\nsvc_ops:x:1001:1001::/home/svc_ops:/bin/bash\n",
                encoding="utf-8",
            )
            (root / "etc" / "sudoers.d" / "94-svc_ops").write_text(
                "svc_ops ALL=(root) NOPASSWD: /usr/bin/id\n",
                encoding="utf-8",
            )
            (root / "var" / "log" / "auth.log").write_text(
                "Dec 13 10:05:00 srv-ops-01 sshd[700]: Accepted publickey for svc_ops from 127.0.0.1 port 50111 ssh2: ED25519 SHA256:RealLab\n"
                "Dec 13 10:05:01 srv-ops-01 sshd[701]: Accepted publickey for backup from 10.10.42.88 port 51290 ssh2: ED25519 SHA256:xY9kMockFingerprint\n",
                encoding="utf-8",
            )

            post = run_post(str(root), str(tdir))
            self.assertGreater(post["events_normalized"], 0)
            self.assertGreater(post["correlations"], 0)

            events_file = tdir / "events.jsonl"
            events = [json.loads(line) for line in events_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            provs = {e["provenance"] for e in events}
            self.assertIn("real_execution", provs)
            self.assertIn("real_telemetry", provs)
            self.assertIn("synthetic_event", provs)

            corr = json.loads((tdir / "correlation_report.json").read_text(encoding="utf-8"))
            pivots = {(c["pivot_type"], c["pivot_value"]) for c in corr["correlations"]}
            self.assertIn(("user", "svc_ops"), pivots)

    def test_06_scenario_generator_and_cleanup_regression(self) -> None:
        combos = [
            ("facil", "auto"),
            ("medio", "auto"),
            ("dificil", "auto"),
            ("experto", "auto"),
            ("experto", "A"),
            ("dificil", "B"),
            ("medio", "C"),
            ("experto", "D"),
            ("dificil", "E"),
        ]
        try:
            for diff, story in combos:
                res = subprocess.run(
                    [
                        "bash",
                        str(ROOT_DIR / "engine" / "scenario_generator.sh"),
                        diff,
                        "g1,g2,g3,g6,g7,g8,g9,g10,g11,g12",
                        story,
                    ],
                    cwd=str(ROOT_DIR),
                    env={**os.environ, "AI_ENGINE": "none"},
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                )
                self.assertIn("Escenario preparado:", res.stdout)

                apply_sh = ROOT_DIR / "runtime" / "staging" / "apply_scenario.sh"
                ctx_json = ROOT_DIR / "runtime" / "staging" / "report_context.json"
                assign_txt = ROOT_DIR / "runtime" / "staging" / "asignacion_revision.txt"
                manifest_json = ROOT_DIR / "runtime" / "last_manifest.json"

                self.assertTrue(apply_sh.is_file())
                self.assertTrue(ctx_json.is_file())
                self.assertTrue(assign_txt.is_file())
                self.assertTrue(manifest_json.is_file())

                subprocess.run(["bash", "-n", str(apply_sh)], check=True, timeout=5)

                ctx = json.loads(ctx_json.read_text(encoding="utf-8"))
                self.assertEqual(ctx["difficulty"], diff)
                self.assertEqual(ctx["storyline"], story)

                # Verificar que el ticket asignacion_revision.txt no contiene rutas ni spoilers del manifiesto
                assign_body = assign_txt.read_text(encoding="utf-8")
                self.assertNotIn("last_manifest.json", assign_body)
                self.assertNotIn("apply_scenario.sh", assign_body)
        finally:
            subprocess.run(
                ["bash", str(ROOT_DIR / "engine" / "cleanup.sh")],
                cwd=str(ROOT_DIR),
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )

    def _setup_isolated_lab_workspace(self, tmp_dir: Path) -> tuple[Path, Path, Path, Path]:
        ws = tmp_dir / "ws"
        ws.mkdir(parents=True)
        shutil.copy2(ROOT_DIR / "lab.sh", ws / "lab.sh")
        os.chmod(ws / "lab.sh", 0o755)
        for sub in ("config", "engine", "ai", "public"):
            src = ROOT_DIR / sub
            if src.exists():
                shutil.copytree(src, ws / sub)

        mock_bin = tmp_dir / "mock_bin"
        mock_bin.mkdir(parents=True)
        calls_log = tmp_dir / "docker_calls.log"
        state_file = tmp_dir / "container_state.txt"

        mock_docker = mock_bin / "docker"
        mock_docker.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
LOG_FILE="{calls_log}"
STATE_FILE="{state_file}"
printf '%s\\n' "$*" >> "$LOG_FILE"

cmd="${{1:-}}"
shift || true

case "$cmd" in
    info)
        exit 0
        ;;
    image)
        if [[ "${{1:-}}" == "inspect" ]]; then
            exit 0
        fi
        ;;
    ps)
        show_all=0
        for a in "$@"; do
            [[ "$a" == "-a" ]] && show_all=1
        done
        if [[ -f "$STATE_FILE" ]]; then
            st="$(cat "$STATE_FILE")"
            if [[ "$st" == "running" ]] || [[ "$show_all" -eq 1 && -n "$st" ]]; then
                echo "linux-incident-lab"
            fi
        fi
        exit 0
        ;;
    create)
        echo "created" > "$STATE_FILE"
        echo "mock-cid-01"
        exit 0
        ;;
    cp)
        exit 0
        ;;
    start)
        if [[ "${{MOCK_DOCKER_CRASH_ON_START:-0}}" == "1" ]]; then
            echo "exited" > "$STATE_FILE"
        else
            echo "running" > "$STATE_FILE"
        fi
        exit 0
        ;;
    exec)
        if [[ -f "$STATE_FILE" && "$(cat "$STATE_FILE")" == "running" ]]; then
            exit 0
        fi
        exit 1
        ;;
    logs)
        echo "[mock-logs] container output"
        exit 0
        ;;
    stats)
        echo " Consumo real  : RAM 54MiB / 768MiB | CPU 0.10%"
        exit 0
        ;;
    stop)
        if [[ -f "$STATE_FILE" ]]; then
            echo "exited" > "$STATE_FILE"
        fi
        exit 0
        ;;
    rm)
        rm -f "$STATE_FILE"
        exit 0
        ;;
esac
exit 0
""",
            encoding="utf-8",
        )
        os.chmod(mock_docker, 0o755)

        conf_path = ws / "config" / "lab.conf"
        conf_path.write_text(
            "\n".join([
                'LAB_CONTAINER_NAME="linux-incident-lab"',
                'LAB_IMAGE_NAME="linux-incident-lab:g5"',
                'LAB_HOSTNAME="srv-ops-01"',
                'LAB_SSH_BIND_IP="127.0.0.1"',
                'LAB_SSH_PORT="2222"',
                'LAB_AUDITOR_USER="auditor"',
                'LAB_AUDITOR_PASS="TestPassSecure_2026!"',
                'LAB_MEM_LIMIT="512m"',
                'LAB_MEM_SWAP_LIMIT="512m"',
                'LAB_CPU_LIMIT="1.0"',
                'LAB_PIDS_LIMIT="128"',
                'AI_ENGINE="none"',
                'LAB_CLEAN_ON_EXIT="true"',
                'LAB_ACTIVE_MODULES="g1,g2,g3,g6,g7,g8,g9,g10,g11,g12"',
            ]) + "\n",
            encoding="utf-8",
        )
        return ws, mock_bin, calls_log, state_file

    def test_07_lab_lifecycle_menu_exit_and_resource_floors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, mock_bin, calls_log, state_file = self._setup_isolated_lab_workspace(Path(tmp))
            env = {
                **os.environ,
                "PATH": f"{mock_bin}:{os.environ.get('PATH', '')}",
                "AI_ENGINE": "none",
            }

            # 1) Iniciar escenario desde el menú (1 -> 1) y salir del menú (3)
            res = subprocess.run(
                ["bash", str(ws / "lab.sh")],
                cwd=str(ws),
                env=env,
                input="1\n1\n3\n",
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )

            self.assertIn("LABORATORIO ACTIVO Y LISTO", res.stdout)
            self.assertIn("permanece activo en segundo plano", res.stdout)
            self.assertIn("aplicando piso 768m", res.stderr)
            self.assertIn("aplicando piso 1024m", res.stderr)
            self.assertIn("aplicando piso 256", res.stderr)

            # Verificar que el contenedor SIGUE encendido al salir del menú
            self.assertTrue(state_file.is_file())
            self.assertEqual(state_file.read_text(encoding="utf-8").strip(), "running")

            calls = calls_log.read_text(encoding="utf-8").splitlines()
            create_calls = [c for c in calls if c.startswith("create ")]
            self.assertEqual(len(create_calls), 1)
            self.assertNotIn("--rm", create_calls[0])
            self.assertIn("--memory=768m", create_calls[0])
            self.assertIn("--memory-swap=1024m", create_calls[0])
            self.assertIn("--pids-limit=256", create_calls[0])

            start_idx = next(i for i, c in enumerate(calls) if c.startswith("start "))
            calls_after_start = calls[start_idx + 1 :]
            self.assertFalse(any(c.startswith(("stop ", "rm ")) for c in calls_after_start))

            # 2) Verificar --status refleja pisos y estado running
            st_res = subprocess.run(
                ["bash", str(ws / "lab.sh"), "--status"],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            self.assertIn("EN EJECUCIÓN", st_res.stdout)
            self.assertIn("768m", st_res.stdout)
            self.assertIn("1024m", st_res.stdout)
            self.assertIn("PIDs: 256", st_res.stdout)

            # 3) Solo --stop debe detener y eliminar el contenedor
            stop_res = subprocess.run(
                ["bash", str(ws / "lab.sh"), "--stop"],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            self.assertIn("detenido y eliminado", stop_res.stdout)
            self.assertFalse(state_file.exists())

    def test_08_lab_preserves_crashed_container_for_inspection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, mock_bin, calls_log, state_file = self._setup_isolated_lab_workspace(Path(tmp))
            env = {
                **os.environ,
                "PATH": f"{mock_bin}:{os.environ.get('PATH', '')}",
                "AI_ENGINE": "none",
                "MOCK_DOCKER_CRASH_ON_START": "1",
            }

            res = subprocess.run(
                ["bash", str(ws / "lab.sh"), "--start", "facil"],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("docker ps -a", res.stderr)

            # El contenedor fallido no debe borrarse tras docker start para poder inspeccionar logs
            self.assertTrue(state_file.is_file())
            self.assertEqual(state_file.read_text(encoding="utf-8").strip(), "exited")
            calls = calls_log.read_text(encoding="utf-8").splitlines()
            start_idx = next(i for i, c in enumerate(calls) if c.startswith("start "))
            self.assertFalse(any(c.startswith("rm ") for c in calls[start_idx + 1 :]))

    def test_09_sshd_config_and_shell_startup_non_blocking(self) -> None:
        sshd_cfg = (ROOT_DIR / "docker" / "sshd_config").read_text(encoding="utf-8")
        active_lines = [
            ln.strip()
            for ln in sshd_cfg.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        cfg_map: dict[str, str] = {}
        for ln in active_lines:
            parts = ln.split(None, 1)
            if len(parts) == 2:
                cfg_map[parts[0].lower()] = parts[1]

        self.assertEqual(cfg_map.get("usedns"), "no")
        self.assertEqual(cfg_map.get("gssapiauthentication"), "no")
        self.assertEqual(cfg_map.get("tcpkeepalive"), "yes")
        self.assertEqual(cfg_map.get("ipqos"), "none")
        self.assertGreaterEqual(int(cfg_map.get("clientaliveinterval", "0")), 10)
        self.assertGreaterEqual(int(cfg_map.get("clientalivecountmax", "0")), 3)
        self.assertGreaterEqual(int(cfg_map.get("maxsessions", "0")), 4)
        self.assertNotIn("forcecommand", cfg_map)
        self.assertNotIn("match", cfg_map)

        shell_files = [
            ROOT_DIR / "docker" / "shell" / "etc_profile",
            ROOT_DIR / "docker" / "shell" / "etc_bash.bashrc",
            ROOT_DIR / "docker" / "shell" / "auditor_profile",
            ROOT_DIR / "docker" / "shell" / "auditor_bashrc",
        ]
        forbidden_tokens = ("ForceCommand", "PROMPT_COMMAND=''", "read ", "ssh ", "curl ", "wget ", "sleep ")
        for sf in shell_files:
            self.assertTrue(sf.is_file(), f"Falta {sf}")
            subprocess.run(["bash", "-n", str(sf)], check=True, timeout=5)
            body = sf.read_text(encoding="utf-8")
            self.assertIn("PATH=", body)
            self.assertIn("/usr/local/bin", body)
            self.assertIn("unset TMOUT", body)
            for tok in forbidden_tokens:
                if tok == "PROMPT_COMMAND=''":
                    continue
                self.assertNotIn(tok, body, f"Token potencialmente bloqueante '{tok}' en {sf.name}")
            if "bashrc" in sf.name:
                self.assertIn("stty -ixon", body)
                self.assertIn("PROMPT_COMMAND=''", body)

        # Ejecutar carga real de perfiles en subshell bash no bloqueante
        res = subprocess.run(
            ["bash", "--noprofile", "--rcfile", str(ROOT_DIR / "docker" / "shell" / "auditor_bashrc"), "-ic", "echo SHELL_OK"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        self.assertIn("SHELL_OK", res.stdout)

        dockerfile_body = (ROOT_DIR / "docker" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("useradd -l ", dockerfile_body)
        self.assertIn("COPY docker/shell/etc_profile /etc/profile", dockerfile_body)
        self.assertIn("COPY docker/shell/etc_bash.bashrc /etc/bash.bashrc", dockerfile_body)
        self.assertIn("COPY docker/shell/auditor_profile /home/auditor/.profile", dockerfile_body)
        self.assertIn("COPY docker/shell/auditor_bashrc /home/auditor/.bashrc", dockerfile_body)
        self.assertIn("99-lab-nofile.conf", dockerfile_body)

    def test_10_entrypoint_shims_and_scenarios_no_tty_writes_or_blocking_constructs(self) -> None:
        lab_body = (ROOT_DIR / "lab.sh").read_text(encoding="utf-8")
        self.assertIn("--ulimit nofile=1024:4096", lab_body)

        ep_body = (ROOT_DIR / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("ulimit -n 4096", ep_body)
        self.assertIn("syslog_sim.py </dev/null >/dev/null", ep_body)
        self.assertIn("sock.recvfrom(8192)", ep_body)
        self.assertIn("time.sleep(0.05)", ep_body)
        self.assertIn("apply_scenario.sh </dev/null", ep_body)
        self.assertIn("post_boot_activity.sh\" </dev/null", ep_body)

        # Ningún script del proyecto debe crear FIFOs, nodos de dispositivo ni escribir a TTYs de usuario
        scan_roots = [ROOT_DIR / "docker", ROOT_DIR / "engine"]
        dangerous_patterns = ("mkfifo", "mknod ", "/dev/pts/", "/dev/tty", "wall ", "ForceCommand")
        for sroot in scan_roots:
            for path in sroot.rglob("*"):
                if not path.is_file():
                    continue
                if path.suffix in (".md", ".json", ".conf", ".rules") or "__pycache__" in path.parts:
                    continue
                content = path.read_text(encoding="utf-8", errors="replace")
                for pat in dangerous_patterns:
                    self.assertNotIn(pat, content, f"Patrón bloqueante/TTY '{pat}' hallado en {path}")

        # Validar sintaxis y ejecución real de shims last/lastb/journalctl sin bloqueos
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            auth_log = tpath / "auth.log"
            auth_log.write_text(
                "Dec 15 09:00:01 srv-ops-01 sshd[101]: Failed password for invalid user admin from 192.168.56.77 port 41001 ssh2\n"
                "Dec 15 09:00:02 srv-ops-01 sshd[102]: Failed password for backup from 192.168.56.77 port 41002 ssh2\n"
                "Dec 15 09:05:00 srv-ops-01 sshd[103]: Accepted publickey for auditor from 127.0.0.1 port 41003 ssh2\n",
                encoding="utf-8",
            )
            jdir = tpath / "journal-sim"
            jdir.mkdir()
            (jdir / "ssh.service.log").write_text(
                "Dec 15 08:00:00 srv-ops-01 sshd[99]: Old message [P=6]\n"
                "Dec 15 10:00:00 srv-ops-01 sshd[105]: Recent message [P=3]\n",
                encoding="utf-8",
            )

            # Probar copia aislada de last / lastb / journalctl apuntando a logs temporales
            for shim_name, expected_text in (
                ("last", "auditor"),
                ("lastb", "admin"),
            ):
                shim_src = (ROOT_DIR / "docker" / "shims" / shim_name).read_text(encoding="utf-8")
                shim_tmp = tpath / shim_name
                shim_tmp.write_text(
                    shim_src.replace('AUTH_LOG="/var/log/auth.log"', f'AUTH_LOG="{auth_log}"'),
                    encoding="utf-8",
                )
                res = subprocess.run(["bash", str(shim_tmp)], capture_output=True, text=True, check=True, timeout=5)
                self.assertIn(expected_text, res.stdout)

            j_src = (ROOT_DIR / "docker" / "shims" / "journalctl").read_text(encoding="utf-8")
            j_tmp = tpath / "journalctl"
            j_tmp.write_text(
                j_src.replace('JOURNAL_DIR="/var/log/journal-sim"', f'JOURNAL_DIR="{jdir}"'),
                encoding="utf-8",
            )
            now_year = time.strftime("%Y")
            j_res = subprocess.run(
                ["bash", str(j_tmp), f"--since={now_year}-12-15 09:00:00", "-p", "err"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )
            self.assertIn("Recent message", j_res.stdout)
            self.assertNotIn("Old message", j_res.stdout)

    def test_11_facil_variability_and_strict_difficulty_enforcement(self) -> None:
        observed_chains: set[str] = set()
        observed_payloads: set[str] = set()
        forbidden_higher_tokens = (
            "mantenimiento-disco-oficial",
            "svc_ops",
            "G11-TAMPER",
            "G9-SSH",
            "G9-ACCT",
            "G10-PERSIST",
            "STORY_",
        )

        try:
            # 12 corridas consecutivas sin semilla fija: deben variar sin salirse jamás de 'facil'
            for _ in range(12):
                subprocess.run(
                    [
                        "bash",
                        str(ROOT_DIR / "engine" / "scenario_generator.sh"),
                        "facil",
                        "g1,g2,g3,g6,g7,g8,g9,g10,g11,g12",
                        "auto",
                    ],
                    cwd=str(ROOT_DIR),
                    env={**os.environ, "AI_ENGINE": "none", "LAB_SEED": ""},
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                )

                apply_sh = ROOT_DIR / "runtime" / "staging" / "apply_scenario.sh"
                ctx_json = ROOT_DIR / "runtime" / "staging" / "report_context.json"
                manifest_json = ROOT_DIR / "runtime" / "last_manifest.json"

                subprocess.run(["bash", "-n", str(apply_sh)], check=True, timeout=5)
                apply_body = apply_sh.read_text(encoding="utf-8")
                ctx = json.loads(ctx_json.read_text(encoding="utf-8"))
                manifest = json.loads(manifest_json.read_text(encoding="utf-8"))

                self.assertEqual(ctx["difficulty"], "facil")
                self.assertEqual(ctx["storyline"], "auto")
                self.assertFalse(ctx["deterministic"])
                self.assertEqual(manifest["difficulty"], "facil")
                self.assertEqual(manifest["storyline"], "auto")
                self.assertRegex(manifest["chain"], r"^F[1-6]_")
                self.assertEqual(len(manifest["anomalies"]), 2)

                for tok in forbidden_higher_tokens:
                    self.assertNotIn(tok, apply_body, f"Artefacto de nivel superior '{tok}' filtrado en facil")

                observed_chains.add(manifest["chain"])
                # Ignorar línea con SCENARIO_ID temporal al comparar variabilidad real del escenario
                normalized_lines = [
                    ln for ln in apply_body.splitlines() if not ln.startswith("# Script efímero de inicialización")
                ]
                observed_payloads.add("\n".join(normalized_lines))

            self.assertGreaterEqual(len(observed_chains), 3, f"Poca variedad de cadenas en facil: {observed_chains}")
            self.assertGreaterEqual(len(observed_payloads), 5, "Poca variedad de payload entre corridas consecutivas")

            # Intentar forzar storyline 'D' (experto) con dificultad 'facil': debe rechazarse y quedarse en facil/auto
            force_res = subprocess.run(
                [
                    "bash",
                    str(ROOT_DIR / "engine" / "scenario_generator.sh"),
                    "facil",
                    "g1,g2,g3,g6,g7,g8,g9,g10,g11,g12",
                    "D",
                ],
                cwd=str(ROOT_DIR),
                env={**os.environ, "AI_ENGINE": "none", "LAB_SEED": ""},
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            self.assertIn("forzando modo 'auto'", force_res.stderr)
            forced_manifest = json.loads((ROOT_DIR / "runtime" / "last_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(forced_manifest["difficulty"], "facil")
            self.assertEqual(forced_manifest["storyline"], "auto")
            self.assertRegex(forced_manifest["chain"], r"^F[1-6]_")
            self.assertEqual(len(forced_manifest["anomalies"]), 2)

            # Verificar clasificación de procedencia en IPs sintéticas rotadas
            for ip in ("192.168.56.84", "192.168.56.91", "10.10.42.105", "172.16.31.44"):
                sample_line = f"Dec 15 10:00:00 srv-ops-01 sshd[900]: Failed password for invalid user admin from {ip} port 52418 ssh2"
                self.assertEqual(detect_log_provenance(sample_line), "synthetic_event")
        finally:
            subprocess.run(
                ["bash", str(ROOT_DIR / "engine" / "cleanup.sh")],
                cwd=str(ROOT_DIR),
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )

    def test_12_seed_reproducibility_and_lab_cli_seed(self) -> None:
        def _run_seeded(seed: str) -> dict[str, str]:
            subprocess.run(
                [
                    "bash",
                    str(ROOT_DIR / "engine" / "scenario_generator.sh"),
                    "facil",
                    "g1,g2,g3,g6,g7,g8,g9,g10,g11,g12",
                    "auto",
                    seed,
                ],
                cwd=str(ROOT_DIR),
                env={**os.environ, "AI_ENGINE": "none"},
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            return {
                "apply": (ROOT_DIR / "runtime" / "staging" / "apply_scenario.sh").read_text(encoding="utf-8"),
                "ctx": (ROOT_DIR / "runtime" / "staging" / "report_context.json").read_text(encoding="utf-8"),
                "manifest": (ROOT_DIR / "runtime" / "last_manifest.json").read_text(encoding="utf-8"),
                "assign": (ROOT_DIR / "runtime" / "staging" / "asignacion_revision.txt").read_text(encoding="utf-8"),
            }

        try:
            run_a1 = _run_seeded("semilla-prueba-42")
            run_a2 = _run_seeded("semilla-prueba-42")
            self.assertEqual(run_a1, run_a2, "La misma semilla debe producir salidas idénticas byte a byte")

            ctx_a = json.loads(run_a1["ctx"])
            manifest_a = json.loads(run_a1["manifest"])
            self.assertEqual(ctx_a["seed"], "semilla-prueba-42")
            self.assertTrue(ctx_a["deterministic"])
            self.assertEqual(manifest_a["seed"], "semilla-prueba-42")
            self.assertTrue(manifest_a["deterministic"])

            run_b = _run_seeded("semilla-prueba-99")
            self.assertNotEqual(run_a1["apply"], run_b["apply"])
        finally:
            subprocess.run(
                ["bash", str(ROOT_DIR / "engine" / "cleanup.sh")],
                cwd=str(ROOT_DIR),
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )

        # Validar CLI ./lab.sh --start facil --seed cli-seed-01 en workspace aislado
        with tempfile.TemporaryDirectory() as tmp:
            ws, mock_bin, _, _ = self._setup_isolated_lab_workspace(Path(tmp))
            env = {
                **os.environ,
                "PATH": f"{mock_bin}:{os.environ.get('PATH', '')}",
                "AI_ENGINE": "none",
            }
            res = subprocess.run(
                ["bash", str(ws / "lab.sh"), "--start", "facil", "--seed", "cli-seed-01"],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            self.assertIn("Dificultad / Seed  : facil | cli-seed-01", res.stdout)

            ws_manifest = json.loads((ws / "runtime" / "last_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(ws_manifest["difficulty"], "facil")
            self.assertEqual(ws_manifest["seed"], "cli-seed-01")
            self.assertTrue(ws_manifest["deterministic"])

            # Comparar contra corrida directa con la misma semilla
            ws_apply = (ws / "runtime" / "staging" / "apply_scenario.sh").read_text(encoding="utf-8")
            subprocess.run(
                [
                    "bash",
                    str(ws / "engine" / "scenario_generator.sh"),
                    "facil",
                    "g1,g2,g3,g6,g7,g8,g9,g10,g11,g12",
                    "auto",
                    "cli-seed-01",
                ],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            direct_apply = (ws / "runtime" / "staging" / "apply_scenario.sh").read_text(encoding="utf-8")
            self.assertEqual(ws_apply, direct_apply)


if __name__ == "__main__":
    unittest.main(verbosity=2)
