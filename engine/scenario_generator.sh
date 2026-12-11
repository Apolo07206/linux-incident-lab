#!/usr/bin/env bash
# ==============================================================================
# linux-incident-lab - Generador y Correlador de Escenarios (Nivel G5)
# ==============================================================================
# Selecciona una cadena coherente de anomalías del catálogo cerrado según la
# dificultad (facil, medio, dificil), genera parámetros aleatorios válidos y
# construye:
#   1. runtime/staging/apply_scenario.sh  (inyección segura dentro del contenedor)
#   2. runtime/staging/report_context.json (contexto abstracto sin soluciones)
#   3. runtime/last_manifest.json          (registro interno solo en el host)
# ==============================================================================

set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CATALOG_DIR="${BASE_DIR}/engine/catalog"
STAGING_DIR="${BASE_DIR}/runtime/staging"
RUNTIME_DIR="${BASE_DIR}/runtime"

DIFFICULTY="${1:-facil}"
case "$DIFFICULTY" in
    facil|medio|dificil) ;;
    *)
        echo "Uso: $0 [facil|medio|dificil] [lista_de_modulos]" >&2
        exit 1
        ;;
esac

# Módulos de conocimiento activos (G1-G8). El catálogo G5 siempre está activo.
MODULES="${2:-g1,g2,g3,g6,g7,g8}"
IFS=',' read -ra MODULE_LIST <<< "$MODULES"

mkdir -p "$STAGING_DIR" "$RUNTIME_DIR"

# Cargar las 12 categorías del catálogo cerrado
for cat_file in "${CATALOG_DIR}"/*.sh; do
    # shellcheck source=/dev/null
    source "$cat_file"
done

# Función auxiliar para elegir un elemento aleatorio de una lista de argumentos
pick_random() {
    local items=("$@")
    local count=${#items[@]}
    local idx=$(( RANDOM % count ))
    echo "${items[$idx]}"
}

SCENARIO_ID="INC-$(date '+%Y%m%d-%H%M%S')-$(( 100 + RANDOM % 900 ))"

# Variables de salida de la cadena seleccionada
CHAIN_NAME=""
CHAIN_THEME_ES=""
CHAIN_THEME_EN=""
SELECTED_ITEMS=()
EMITTED_SCRIPT=""
HINTS_LIST=()
CATEGORIES_LIST=()
FALSE_POSITIVES_DESC="Ninguno"

# Helper para añadir una anomalía validada al escenario actual
add_anomaly() {
    local cat_num="$1"
    shift
    local emit_fn="catalog_${cat_num}_emit"
    local meta_fn="catalog_${cat_num}_meta"

    local chunk
    chunk="$("$emit_fn" "$@")"
    EMITTED_SCRIPT="${EMITTED_SCRIPT}"$'\n'"${chunk}"$'\n'

    local meta_out
    meta_out="$("$meta_fn")"
    local anom_id anom_cat anom_pista
    anom_id="$(printf '%s\n' "$meta_out" | awk -F= '/^id=/{print $2}')"
    anom_cat="$(printf '%s\n' "$meta_out" | awk -F= '/^categoria=/{print $2}')"
    anom_pista="$(printf '%s\n' "$meta_out" | awk -F= '/^pista=/{print $2}')"

    SELECTED_ITEMS+=("${anom_id}:${anom_cat} ($*)")
    CATEGORIES_LIST+=("${anom_cat}")
    HINTS_LIST+=("${anom_pista}")
}

# Helper para añadir falsos positivos realistas (solo en nivel difícil)
emit_false_positives() {
    FALSE_POSITIVES_DESC="Tarea cron legítima de disco y verificación normal de inventario"
    cat <<'FPEOF'
# --- [FP-BENIGNO] Falsos positivos legítimos de administración ---
cat <<'FP1' > /opt/servicios/respaldo/check_espacio_disco.sh
#!/usr/bin/env bash
# Script administrativo legítimo de monitoreo de capacidad
df -h / > /var/log/uso_disco.log 2>/dev/null || true
FP1
chmod 750 /opt/servicios/respaldo/check_espacio_disco.sh

cat <<'FPCRON' > /etc/cron.d/mantenimiento-disco-oficial
# Chequeo aprobado por Infraestructura - Ticket CHG-2026-041
SHELL=/bin/bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin
0 */6 * * * root /opt/servicios/respaldo/check_espacio_disco.sh >/dev/null 2>&1
FPCRON
chmod 644 /etc/cron.d/mantenimiento-disco-oficial

printf "%s %s cron[190]: (root) CMD (/opt/servicios/respaldo/check_espacio_disco.sh >/dev/null 2>&1)\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/cron.log
printf "%s %s inventario-api[130]: Healthcheck interno completado (HTTP 200)\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/syslog
FPEOF
}

# ==============================================================================
# Selección de cadenas correlacionadas según dificultad
# ==============================================================================
if [[ "$DIFFICULTY" == "facil" ]]; then
    chain_roll=$(( RANDOM % 4 ))
    worker_p="$(pick_random cache_sync kworker_u telemetry_d idx_agent)"
    port_p="$(pick_random 4812 5052 7443 9199)"
    svc_p="$(pick_random net-telemetry db-sync-agent sys-health-mon)"
    cron_p="$(pick_random sys-health-sync log-rotate-ext metric-push)"

    case "$chain_roll" in
        0)
            CHAIN_NAME="F1_CRON_PERM"
            CHAIN_THEME_ES="ejecución programada inesperada junto con permisos débiles en scripts administrativos"
            CHAIN_THEME_EN="unexpected scheduled execution alongside weak permissions on administrative scripts"
            add_anomaly "06" "$cron_p" "opt_diag"
            add_anomaly "03" "world_writable_script"
            ;;
        1)
            CHAIN_NAME="F2_PROC_NET"
            CHAIN_THEME_ES="proceso en ejecución desde ruta volátil vinculado a un puerto local no documentado"
            CHAIN_THEME_EN="process running from volatile storage paired with an undocumented local listening port"
            add_anomaly "01" "$worker_p" "www-data"
            add_anomaly "11" "$port_p" "www-data"
            ;;
        2)
            CHAIN_NAME="F3_SVC_LOG"
            CHAIN_THEME_ES="servicio registrado fuera del inventario base y eventos inusuales en bitácoras"
            CHAIN_THEME_EN="unregistered service unit alongside unusual entries in system logs"
            add_anomaly "02" "$svc_p" "www-data"
            add_anomaly "10" "ssh_bruteforce_hit"
            ;;
        3)
            CHAIN_NAME="F4_SUID_TIME"
            CHAIN_THEME_ES="binario con privilegios especiales SUID y anomalías en marcas temporales"
            CHAIN_THEME_EN="unexpected SUID binary paired with timestamp discrepancies"
            add_anomaly "09" "$(pick_random local_bin_dot opt_helper)"
            add_anomaly "05" "backdated_2021"
            ;;
    esac

elif [[ "$DIFFICULTY" == "medio" ]]; then
    chain_roll=$(( RANDOM % 4 ))
    worker_p="$(pick_random cache_sync kworker_u telemetry_d idx_agent)"
    port_p="$(pick_random 4812 5052 7443 9199)"
    svc_p="$(pick_random net-telemetry db-sync-agent sys-health-mon auth-relay)"
    cron_p="$(pick_random sys-health-sync log-rotate-ext metric-push)"
    acct_p="$(pick_random backup games)"

    case "$chain_roll" in
        0)
            CHAIN_NAME="M1_SVC_HIDDEN_NET"
            CHAIN_THEME_ES="servicio persistente no autorizado apoyado en artefactos ocultos y escucha en bucle local"
            CHAIN_THEME_EN="unauthorized persistent service backed by hidden artifacts and local loopback listening"
            add_anomaly "02" "$svc_p" "www-data"
            add_anomaly "04" "$(pick_random var_tmp_idx opt_dot)"
            add_anomaly "11" "$port_p" "www-data"
            ;;
        1)
            CHAIN_NAME="M2_USER_PRIV_LOG"
            CHAIN_THEME_ES="uso anómalo de cuenta técnica, delegación excesiva de privilegios y rastros en autenticación"
            CHAIN_THEME_EN="anomalous use of a service account, excessive privilege delegation, and authentication log traces"
            add_anomaly "07" "$acct_p"
            if [[ "$acct_p" == "backup" ]]; then
                add_anomaly "08" "sudoers_backup"
            else
                add_anomaly "08" "sudoers_www"
            fi
            add_anomaly "10" "sudo_failures"
            ;;
        2)
            CHAIN_NAME="M3_CRON_PERM_TIME"
            CHAIN_THEME_ES="automatización programada no autorizada con permisos alterados y manipulación temporal"
            CHAIN_THEME_EN="unauthorized scheduled automation with weakened permissions and timestamp tampering"
            add_anomaly "06" "$cron_p" "tmp_collector"
            add_anomaly "03" "$(pick_random acl_backup_write sticky_missing)"
            add_anomaly "05" "$(pick_random recent_spike future_drift)"
            ;;
        3)
            CHAIN_NAME="M4_PROC_SUID_CFG"
            CHAIN_THEME_ES="proceso no reconocido, binario SUID fuera de catálogo y alteración de configuración local"
            CHAIN_THEME_EN="unrecognized background process, out-of-inventory SUID binary, and local config changes"
            add_anomaly "01" "$worker_p" "auditor"
            add_anomaly "09" "$(pick_random opt_helper var_tmp_bin)"
            add_anomaly "12" "$(pick_random hosts_redirect app_debug_flag)"
            ;;
    esac

else
    # DIFÍCIL: 4 anomalías altamente correlacionadas + falsos positivos realistas
    chain_roll=$(( RANDOM % 3 ))
    worker_p="$(pick_random cache_sync kworker_u telemetry_d idx_agent)"
    port_p="$(pick_random 4812 5052 7443 9199)"
    svc_p="$(pick_random net-telemetry db-sync-agent sys-health-mon auth-relay)"
    cron_p="$(pick_random sys-health-sync log-rotate-ext metric-push)"

    case "$chain_roll" in
        0)
            CHAIN_NAME="D1_PERSISTENCIA_COMPLETA"
            CHAIN_THEME_ES="cadena de persistencia mediante servicio no autorizado, artefactos ocultos, socket local y eventos en registros"
            CHAIN_THEME_EN="persistence chain involving an unauthorized service, hidden artifacts, local socket, and log anomalies"
            add_anomaly "02" "$svc_p" "www-data"
            add_anomaly "04" "var_tmp_idx"
            add_anomaly "11" "$port_p" "www-data"
            add_anomaly "10" "offhours_recon"
            ;;
        1)
            CHAIN_NAME="D2_ESCALADA_CUENTA_CFG"
            CHAIN_THEME_ES="actividad sospechosa en cuenta técnica, escalada mediante privilegios/ACL, permisos relajados y cambios de configuración"
            CHAIN_THEME_EN="suspicious service account activity, privilege/ACL drift, loose permissions, and configuration tampering"
            add_anomaly "07" "backup"
            add_anomaly "08" "sudoers_backup"
            add_anomaly "03" "acl_backup_write"
            add_anomaly "12" "app_debug_flag"
            ;;
        2)
            CHAIN_NAME="D3_CRON_PROC_SUID_TIME"
            CHAIN_THEME_ES="tarea periódica encubierta, proceso residente en memoria temporal, binario SUID inusual y manipulación de fechas"
            CHAIN_THEME_EN="covert scheduled job, memory-backed worker process, unusual SUID binary, and timestamp manipulation"
            add_anomaly "06" "$cron_p" "spool_sync"
            add_anomaly "01" "$worker_p" "www-data"
            add_anomaly "09" "var_tmp_bin"
            add_anomaly "05" "recent_spike"
            ;;
    esac

    EMITTED_SCRIPT="${EMITTED_SCRIPT}"$'\n'"$(emit_false_positives)"$'\n'
fi

# ==============================================================================
# Inyección de módulos de conocimiento (G1, G2, G3, G6, G7, G8)
# Cada módulo aporta una inyección de solo lectura / simulación honesta al
# contenedor. El catálogo G5 (anomalías) siempre está activo.
# ==============================================================================
for mod in "${MODULE_LIST[@]}"; do
    mod="${mod//[[:space:]]/}"
    [[ -z "$mod" ]] && continue

    resolved=""
    for cand in "${BASE_DIR}/engine/modules"/*/; do
        [[ -d "$cand" ]] || continue
        mod_dir_name="$(basename "$cand")"
        if [[ "$mod_dir_name" == "$mod" || "$mod_dir_name" == "${mod}_"* ]]; then
            resolved="$cand"
            break
        fi
    done
    [[ -n "$resolved" ]] || continue

    mod_name="$(basename "$resolved")"
    fn="emit_${mod_name}"
    if [[ -f "${resolved}/inject.sh" ]]; then
        # shellcheck source=/dev/null
        source "${resolved}/inject.sh"
    fi
    if declare -F "$fn" >/dev/null 2>&1; then
        chunk="$("$fn")"
        if [[ -n "$chunk" ]]; then
            EMITTED_SCRIPT="${EMITTED_SCRIPT}"$'\n'"${chunk}"$'\n'
        fi
    fi
done

# ==============================================================================
# Construir script final apply_scenario.sh (ejecutado como root antes de sshd)
# ==============================================================================
cat <<EOF > "${STAGING_DIR}/apply_scenario.sh"
#!/usr/bin/env bash
# Script efímero de inicialización de escenario (${SCENARIO_ID})
# Se ejecuta una sola vez en arranque y se elimina antes de abrir SSH.
set -euo pipefail

${EMITTED_SCRIPT}

# Instalar reporte de asignación para el analista (generado previamente en host)
if [[ -f /run/lab-init/asignacion_revision.txt ]]; then
    mkdir -p /home/auditor/stock
    cp /run/lab-init/asignacion_revision.txt /home/auditor/stock/asignacion_revision.txt
    chown auditor:auditor /home/auditor/stock/asignacion_revision.txt
    chmod 644 /home/auditor/stock/asignacion_revision.txt
fi
EOF
chmod 700 "${STAGING_DIR}/apply_scenario.sh"

# ==============================================================================
# Exportar contexto sanitizado para el módulo redactor (sin rutas ni soluciones)
# ==============================================================================
python3 - <<PYEOF
import json

context = {
    "scenario_id": "${SCENARIO_ID}",
    "difficulty": "${DIFFICULTY}",
    "theme_es": "${CHAIN_THEME_ES}",
    "theme_en": "${CHAIN_THEME_EN}",
    "categories": $(printf '%s\n' "${CATEGORIES_LIST[@]}" | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))'),
    "subtle_hints": $(printf '%s\n' "${HINTS_LIST[@]}" | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))')
}

with open("${STAGING_DIR}/report_context.json", "w", encoding="utf-8") as f:
    json.dump(context, f, ensure_ascii=False, indent=2)

manifest = {
    "scenario_id": "${SCENARIO_ID}",
    "difficulty": "${DIFFICULTY}",
    "chain": "${CHAIN_NAME}",
    "anomalies": $(printf '%s\n' "${SELECTED_ITEMS[@]}" | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))'),
    "false_positives": "${FALSE_POSITIVES_DESC}"
}

with open("${RUNTIME_DIR}/last_manifest.json", "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
PYEOF

# ==============================================================================
# Generar /home/auditor/stock/asignacion_revision.txt (en staging) y apagar redactor
# ==============================================================================
if [[ -f "${BASE_DIR}/ai/narrator.py" ]]; then
    python3 "${BASE_DIR}/ai/narrator.py"
fi

echo "Escenario preparado: ${SCENARIO_ID} (Dificultad: ${DIFFICULTY})"

