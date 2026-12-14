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
from event_normalizer import collect_and_normalize  # noqa: E402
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
