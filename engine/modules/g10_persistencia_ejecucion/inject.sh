#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G10 - Persistencia y ejecución de procesos (inyección al contenedor)
# ==============================================================================
# Proporciona:
#   - Referencia técnica G10 sobre persistencia y ejecución observable en /proc
#   - Helpers reales de persistencia (cron real, unidad de servicio, clave SSH
#     funcional aislada, proceso persistente y ejecución transitoria con cierre)
# ==============================================================================

emit_g10_persistencia_ejecucion() {
    cat <<'CHUNKEOF'
# --- [MOD-G10] Persistencia y ejecución de procesos ---
mkdir -p /opt/servicios/inventario
cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G10_persistencia_ejecucion.md
# Referencia de investigación: Persistencia y Ejecución (G10)

## Superficies de persistencia a inspeccionar
- Tareas programadas: `/etc/cron.d/`, `/etc/crontab`, `/var/spool/cron/crontabs/`.
- Unidades systemd: `/etc/systemd/system/*.service` y enlaces en
  `/etc/systemd/system/multi-user.target.wants/` (`systemctl list-unit-files`).
- Claves SSH: `~/.ssh/authorized_keys`, `/var/backups/.ssh/authorized_keys` y
  parámetros en `/etc/ssh/sshd_config`.
- Scripts de inicio y procesos residentes: `/opt/servicios/`, `/dev/shm/`,
  `/var/tmp/`, `/usr/local/libexec/`.

## Telemetría real de procesos (`/proc` + colector del laboratorio)
- Cada proceso activo expone `PID`, `PPID`, `UID`, `EUID`, `cmdline`, `exe`,
  `cwd` y tiempo de inicio en `/proc/<PID>/`.
- Los procesos efímeros que terminan durante el escenario quedan registrados
  con `started_at` y `ended_at` en `/var/lib/lab-telemetry/events.jsonl`
  cuando G11 está activo.
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G10_persistencia_ejecucion.md
CHUNKEOF
}

# Helper para crear persistencia funcional por clave SSH + proceso en segundo plano observable
g10_emit_ssh_key_and_worker() {
    local target_user="${1:-auditor}"
    local tag="${2:-ops_telemetry_agent}"

    case "$target_user" in
        auditor|svc_ops|www-data) ;;
        *) target_user="auditor" ;;
    esac
    case "$tag" in
        ops_telemetry_agent|diag_daemon|sync_worker) ;;
        *) tag="ops_telemetry_agent" ;;
    esac

    local worker_path="/var/tmp/.${tag}.py"

    cat <<EOF
# --- [G10-PERSIST] Clave SSH funcional y proceso en segundo plano (${tag}) ---
mkdir -p /run/lab-engine
ssh-keygen -t ed25519 -f "/run/lab-engine/${tag}_ed25519" -N "" -C "persist-${tag}@srv-ops-01" -q
if [[ "${target_user}" == "auditor" ]]; then
    mkdir -p /home/auditor/.ssh
    cat "/run/lab-engine/${tag}_ed25519.pub" >> /home/auditor/.ssh/authorized_keys
    chown -R auditor:auditor /home/auditor/.ssh
    chmod 700 /home/auditor/.ssh
    chmod 600 /home/auditor/.ssh/authorized_keys
elif [[ "${target_user}" == "svc_ops" ]] && id svc_ops >/dev/null 2>&1; then
    mkdir -p /home/svc_ops/.ssh
    cat "/run/lab-engine/${tag}_ed25519.pub" >> /home/svc_ops/.ssh/authorized_keys
    chown -R svc_ops:svc_ops /home/svc_ops/.ssh
    chmod 700 /home/svc_ops/.ssh
    chmod 600 /home/svc_ops/.ssh/authorized_keys
fi

cat <<'PYWORK' > "${worker_path}"
#!/usr/bin/env python3
import os
import signal
import time

running = True


def _stop(_sig, _frm):
    global running
    running = False


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

while running:
    time.sleep(2)
PYWORK
chmod 755 "${worker_path}"
if id "${target_user}" >/dev/null 2>&1; then
    chown "${target_user}:${target_user}" "${worker_path}" 2>/dev/null || true
    nohup su -s /bin/sh "${target_user}" -c "cd /var/tmp && exec python3 ${worker_path} --daemon=${tag}" >/dev/null 2>&1 </dev/null &
fi
EOF
}
