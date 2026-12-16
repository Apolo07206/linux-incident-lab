#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 01: Procesos sospechosos
# ==============================================================================
# Identificador : PROC-01
# Categoría     : Procesos sospechosos
# Desc. interna : Ejecuta un proceso inofensivo en segundo plano desde una ruta
#                 atípica (/dev/shm o /var/tmp) imitando nombres del sistema.
# Parámetros    : worker_tag (cache_sync | kworker_u | telemetry_d | idx_agent)
#                 owner_user (www-data | auditor | backup)
# Evidencias    : Proceso visible en ps aux / pgrep / top, script en ruta temporal.
# Pista sutil   : Se perciben ciclos de ejecución inusuales fuera de rutas estándar.
# Limpieza      : Detener PID y eliminar el archivo temporal del trabajador.
# ==============================================================================

catalog_01_emit() {
    local worker_tag="${1:-cache_sync}"
    local owner_user="${2:-www-data}"
    local loc_variant="${3:-shm}"

    # Validación estricta por lista blanca
    case "$worker_tag" in
        cache_sync|kworker_u|telemetry_d|idx_agent) ;;
        *) worker_tag="cache_sync" ;;
    esac
    case "$owner_user" in
        www-data|auditor|backup) ;;
        *) owner_user="www-data" ;;
    esac
    case "$loc_variant" in
        shm|vartmp) ;;
        *) loc_variant="shm" ;;
    esac

    local script_path="/dev/shm/.${worker_tag}.py"
    if [[ "$loc_variant" == "vartmp" ]]; then
        script_path="/var/tmp/.${worker_tag}.py"
    fi
    local log_note="/var/log/syslog"

    cat <<EOF
# --- [PROC-01] Proceso sospechoso (${worker_tag}) ---
cat <<'PYWORKER' > "${script_path}"
#!/usr/bin/env python3
import signal
import time

running = True


def _stop(_signum, _frame):
    global running
    running = False


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

# Trabajador de simulación benigno (no realiza acciones de red ni destructivas)
while running:
    time.sleep(1)
PYWORKER
chown ${owner_user}:${owner_user} "${script_path}"
chmod 750 "${script_path}"
nohup su -s /bin/sh ${owner_user} -c "exec python3 ${script_path}" >/dev/null 2>&1 </dev/null &
printf "%s %s kernel: [UFW/PROC] proceso en memoria iniciado desde almacenamiento volátil (%s)\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${owner_user}" >> "${log_note}"
EOF
}

catalog_01_meta() {
    cat <<'EOF'
id=PROC-01
categoria=Procesos sospechosos
pista=Se han observado procesos activos consumiendo ciclos fuera de las rutas habituales de aplicaciones.
EOF
}
