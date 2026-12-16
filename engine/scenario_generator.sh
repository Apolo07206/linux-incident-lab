#!/usr/bin/env bash
# ==============================================================================
# linux-incident-lab - Generador y Correlador de Escenarios (G5 + G1-G12)
# ==============================================================================
# Selecciona una cadena coherente de anomalías del catálogo cerrado y/o una
# historia narrativa realista (Escenarios A-E) según la dificultad
# (facil, medio, dificil, experto), genera parámetros aleatorios válidos y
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
    facil|medio|dificil|experto) ;;
    *)
        echo "Uso: $0 [facil|medio|dificil|experto] [lista_de_modulos] [storyline: auto|A|B|C|D|E]" >&2
        exit 1
        ;;
esac

# Módulos de conocimiento activos (G1-G12). El catálogo G5 siempre está activo.
MODULES="${2:-g1,g2,g3,g6,g7,g8,g9,g10,g11,g12}"
IFS=',' read -ra MODULE_LIST <<< "$MODULES"

STORYLINE="${3:-auto}"
case "$STORYLINE" in
    auto|A|B|C|D|E) ;;
    *) STORYLINE="auto" ;;
esac

# Filtro estricto: la dificultad elegida nunca permite storylines de nivel superior
case "$DIFFICULTY" in
    facil)
        if [[ "$STORYLINE" != "auto" ]]; then
            echo "[!] Aviso: el storyline '${STORYLINE}' requiere dificultad superior; forzando modo 'auto' exclusivo de nivel fácil." >&2
            STORYLINE="auto"
        fi
        ;;
    medio)
        if [[ "$STORYLINE" != "auto" && "$STORYLINE" != "B" && "$STORYLINE" != "C" ]]; then
            echo "[!] Aviso: el storyline '${STORYLINE}' corresponde a dificultad superior; forzando modo 'auto' de nivel medio." >&2
            STORYLINE="auto"
        fi
        ;;
    dificil)
        if [[ "$STORYLINE" == "D" ]]; then
            echo "[!] Aviso: el storyline 'D' corresponde a nivel experto; forzando modo 'auto' de nivel difícil." >&2
            STORYLINE="auto"
        fi
        ;;
esac

SEED_INPUT="${4:-${LAB_SEED:-}}"

mkdir -p "$STAGING_DIR" "$RUNTIME_DIR"

# Generar pool de entropía (determinista si se especifica semilla; /dev/urandom en caso contrario)
RAND_META="$(python3 - "$SEED_INPUT" <<'PYEOF'
import hashlib, os, random, sys

seed_in = sys.argv[1].strip()
if seed_in:
    deterministic = "true"
    effective_seed = seed_in
    seed_int = int.from_bytes(hashlib.sha256(seed_in.encode("utf-8")).digest()[:8], "big")
    seed_tag = hashlib.sha256(seed_in.encode("utf-8")).hexdigest()[:8].upper()
else:
    deterministic = "false"
    raw = os.urandom(8)
    seed_int = int.from_bytes(raw, "big")
    effective_seed = raw.hex()[:12]
    seed_tag = raw.hex()[:8].upper()

rng = random.Random(seed_int)
nums = " ".join(str(rng.randrange(0, 1000000)) for _ in range(48))
print(f"{deterministic}|{effective_seed}|{seed_tag}|{nums}")
PYEOF
)"

IFS='|' read -r DETERMINISTIC EFFECTIVE_SEED SEED_TAG RAND_STR <<< "$RAND_META"
read -ra RAND_POOL <<< "$RAND_STR"
RAND_IDX=0

next_rand() {
    local idx=$(( RAND_IDX % ${#RAND_POOL[@]} ))
    local val="${RAND_POOL[$idx]}"
    RAND_IDX=$(( RAND_IDX + 1 ))
    echo "$val"
}

rand_int() {
    local mod="$1"
    local r
    r="$(next_rand)"
    echo $(( r % mod ))
}

# Cargar las 12 categorías del catálogo cerrado G5
for cat_file in "${CATALOG_DIR}"/*.sh; do
    # shellcheck source=/dev/null
    source "$cat_file"
done

# Cargar helpers de módulos avanzados G9-G12 si existen
for adv_mod in g9_identidad_auth g10_persistencia_ejecucion g11_telemetria_fim g12_red_correlacion; do
    if [[ -f "${BASE_DIR}/engine/modules/${adv_mod}/inject.sh" ]]; then
        # shellcheck source=/dev/null
        source "${BASE_DIR}/engine/modules/${adv_mod}/inject.sh"
    fi
done

pick_random() {
    local items=("$@")
    local count=${#items[@]}
    local idx
    idx="$(rand_int "$count")"
    echo "${items[$idx]}"
}

if [[ "$DETERMINISTIC" == "true" ]]; then
    SCENARIO_ID="INC-S-${SEED_TAG}"
else
    SCENARIO_ID="INC-$(date '+%Y%m%d-%H%M%S')-$(( 100 + $(rand_int 900) ))"
fi

CHAIN_NAME=""
CHAIN_THEME_ES=""
CHAIN_THEME_EN=""
SELECTED_ITEMS=()
EMITTED_SCRIPT=""
HINTS_LIST=()
CATEGORIES_LIST=()
FALSE_POSITIVES_DESC="Ninguno"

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

add_raw_stage() {
    local item_label="$1"
    local cat_label="$2"
    local hint_text="$3"
    local chunk="$4"
    EMITTED_SCRIPT="${EMITTED_SCRIPT}"$'\n'"${chunk}"$'\n'
    SELECTED_ITEMS+=("${item_label}")
    CATEGORIES_LIST+=("${cat_label}")
    HINTS_LIST+=("${hint_text}")
}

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

emit_storyline_A() {
    CHAIN_NAME="STORY_A_COMPROMISO_CUENTA"
    CHAIN_THEME_ES="posible compromiso de cuenta con intentos SSH reiterados, alta de acceso auxiliar, delegación sudo y persistencia en segundo plano"
    CHAIN_THEME_EN="suspected account compromise involving repeated SSH attempts, auxiliary account provisioning, sudo delegation, and background persistence"

    if declare -F g9_emit_real_ssh_activity >/dev/null 2>&1; then
        add_raw_stage "G9-SSH:Autenticación OpenSSH real (127.0.0.1)" "Identidad y autenticación" \
            "Se observaron intentos de acceso SSH seguidos de una sesión autenticada en registros del demonio SSH." \
            "$(g9_emit_real_ssh_activity auth_burst_and_key_login)"
    fi
    if declare -F g9_emit_real_account_lifecycle >/dev/null 2>&1; then
        add_raw_stage "G9-ACCT:Cuenta real svc_ops + sudoers" "Identidad y privilegios" \
            "Conviene auditar cuentas recién creadas, miembros de grupos administrativos y reglas en sudoers." \
            "$(g9_emit_real_account_lifecycle svc_ops persistence_sudo)"
    fi
    if declare -F g10_emit_ssh_key_and_worker >/dev/null 2>&1; then
        add_raw_stage "G10-PERSIST:Clave SSH y proceso en /var/tmp" "Persistencia y ejecución" \
            "Existen indicios de procesos persistentes fuera de rutas estándar y nuevas claves autorizadas." \
            "$(g10_emit_ssh_key_and_worker svc_ops ops_telemetry_agent)"
    fi
    add_anomaly "10" "ssh_bruteforce_hit"
}

emit_storyline_B() {
    CHAIN_NAME="STORY_B_PERSISTENCIA_SERVICIO"
    CHAIN_THEME_ES="instalación de persistencia mediante unidad de servicio, proceso en memoria temporal, socket TCP local y alteración de configuración"
    CHAIN_THEME_EN="persistence via an undocumented service unit, volatile-memory process execution, local TCP socket activity, and config modification"

    local svc_p port_p
    svc_p="$(pick_random net-telemetry db-sync-agent sys-health-mon)"
    port_p="$(pick_random 6443 7443 9199)"

    add_anomaly "02" "$svc_p" "www-data"
    add_anomaly "01" "telemetry_d" "www-data"
    if declare -F g12_emit_local_network_pair >/dev/null 2>&1; then
        add_raw_stage "G12-NET:Par TCP loopback 127.0.0.1:${port_p}" "Red y correlación" \
            "Se detectó actividad de red local con sockets en escucha y conexión establecida vinculados a procesos internos." \
            "$(g12_emit_local_network_pair "$port_p" www-data)"
    else
        add_anomaly "11" "$port_p" "www-data"
    fi
    add_anomaly "12" "app_debug_flag"
}

emit_storyline_C() {
    CHAIN_NAME="STORY_C_ABUSO_PRIVILEGIOS"
    CHAIN_THEME_ES="abuso de privilegios sobre cuentas auxiliares, relajación de ACLs y cambios en archivos sensibles del sistema"
    CHAIN_THEME_EN="privilege abuse across auxiliary accounts, weakened ACL permissions, and sensitive system file modifications"

    if declare -F g9_emit_real_account_lifecycle >/dev/null 2>&1; then
        add_raw_stage "G9-ACCT:Modificación real shell/HOME maint_sync" "Identidad y privilegios" \
            "Una cuenta auxiliar sufrió cambios recientes en shell, directorio HOME y estado de bloqueo." \
            "$(g9_emit_real_account_lifecycle maint_sync locked_unlock_shell)"
    fi
    add_anomaly "08" "sudoers_backup"
    add_anomaly "03" "acl_backup_write"
    add_anomaly "12" "hosts_redirect"
    add_anomaly "10" "sudo_failures"
}

emit_storyline_D() {
    CHAIN_NAME="STORY_D_MANIPULACION_EVIDENCIAS"
    CHAIN_THEME_ES="actividad sospechosa seguida de alteración o truncado de bitácoras y manipulación de permisos/timestamps"
    CHAIN_THEME_EN="suspicious activity followed by log tampering, truncation, and permission or timestamp alteration"

    if declare -F g9_emit_real_account_lifecycle >/dev/null 2>&1; then
        add_raw_stage "G9-ACCT:Cuenta svc_ops con privilegios" "Identidad y privilegios" \
            "Revisa cambios recientes en cuentas y delegaciones sudoers." \
            "$(g9_emit_real_account_lifecycle svc_ops persistence_sudo)"
    fi
    add_anomaly "06" "sys-health-sync" "tmp_collector"
    if declare -F g11_emit_log_tampering >/dev/null 2>&1; then
        local tmode="strip_and_truncate"
        [[ "$DIFFICULTY" == "experto" ]] && tmode="chmod_and_timestomp"
        add_raw_stage "G11-TAMPER:Manipulación de bitácoras (${tmode})" "Integridad y registros" \
            "Se detectan inconsistencias de tamaño, permisos o continuidad temporal en bitácoras del sistema." \
            "$(g11_emit_log_tampering "$tmode")"
    fi
}

emit_storyline_E() {
    CHAIN_NAME="STORY_E_FALSO_POSITIVO"
    CHAIN_THEME_ES="alertas iniciales por actividad administrativa reciente, procesos de mantenimiento y cambios programados"
    CHAIN_THEME_EN="initial alerts triggered by recent administrative maintenance, scheduled healthchecks, and approved configuration adjustments"

    FALSE_POSITIVES_DESC="Escenario completo de falso positivo administrativo legítimo (CHG-2026-041 y CHG-2026-118)"
    if declare -F g9_emit_real_account_lifecycle >/dev/null 2>&1; then
        add_raw_stage "G9-BENIGN:Cuenta bloqueada documentada CHG-2026-118" "Actividad administrativa legítima" \
            "Se registró mantenimiento reciente sobre cuentas auxiliares; verifica si corresponde a cambios aprobados." \
            "$(g9_emit_real_account_lifecycle deploy_aux legit_admin_change)"
    fi
    EMITTED_SCRIPT="${EMITTED_SCRIPT}"$'\n'"$(emit_false_positives)"$'\n'
    # Chequeo legítimo local hacia inventario-api (127.0.0.1:8080)
    add_raw_stage "G12-BENIGN:Verificación HTTP interna hacia inventario-api:8080" "Red y servicios" \
        "Existe tráfico local hacia el puerto interno de inventario; valida si corresponde al servicio oficial." \
        "$(cat <<'BENNET'
cat <<'BENPY' > /opt/servicios/respaldo/healthcheck_inventario.py
#!/usr/bin/env python3
import urllib.request
try:
    with urllib.request.urlopen("http://127.0.0.1:8080/", timeout=2) as r:
        _ = r.read()
except Exception:
    pass
BENPY
chmod 750 /opt/servicios/respaldo/healthcheck_inventario.py
mkdir -p /run/lab-init
cat <<'POSTBEN' >> /run/lab-init/post_boot_activity.sh
python3 /opt/servicios/respaldo/healthcheck_inventario.py >/dev/null 2>&1 || true
printf "%s %s healthcheck_inventario[215]: Verificacion HTTP 200 contra 127.0.0.1:8080 aprobada (CHG-2026-041)\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/syslog
POSTBEN
chmod 700 /run/lab-init/post_boot_activity.sh
BENNET
)"
}

# ==============================================================================
# Parámetros rotatorios comunes validados por lista blanca
# ==============================================================================
worker_p="$(pick_random cache_sync kworker_u telemetry_d idx_agent)"
worker_user_p="$(pick_random www-data auditor)"
worker_loc_p="$(pick_random shm vartmp)"
port_p="$(pick_random 4812 5052 7443 9199)"
svc_p="$(pick_random net-telemetry db-sync-agent sys-health-mon auth-relay)"
cron_p="$(pick_random sys-health-sync log-rotate-ext metric-push)"
cron_target_p="$(pick_random tmp_collector opt_diag spool_sync)"
src_ip_p="$(pick_random 192.168.56.77 192.168.56.84 192.168.56.91 172.16.31.44)"
bad_user_p="$(pick_random admin deploy_ext oracle soporte_ext)"
acct_ip_p="$(pick_random 10.10.42.88 10.10.42.105 172.16.31.44)"
acct_port_p="$(pick_random 51290 52418 53804 54112)"

# ==============================================================================
# Selección de escenario según storyline explícito o dificultad
# ==============================================================================
if [[ "$STORYLINE" != "auto" && "$DIFFICULTY" != "facil" ]]; then
    case "$STORYLINE" in
        A) emit_storyline_A ;;
        B) emit_storyline_B ;;
        C) emit_storyline_C ;;
        D) emit_storyline_D ;;
        E) emit_storyline_E ;;
    esac
    if [[ "$DIFFICULTY" == "dificil" || "$DIFFICULTY" == "experto" ]] && [[ "$STORYLINE" != "E" ]]; then
        EMITTED_SCRIPT="${EMITTED_SCRIPT}"$'\n'"$(emit_false_positives)"$'\n'
    fi
elif [[ "$DIFFICULTY" == "facil" ]]; then
    # Nivel FÁCIL estricto: exactamente 2 anomalías directas G5 sin tampering ni mezcla de niveles superiores
    chain_roll="$(rand_int 6)"

    case "$chain_roll" in
        0)
            CHAIN_NAME="F1_CRON_PERM"
            CHAIN_THEME_ES="ejecución programada inesperada junto con permisos débiles en scripts o directorios operativos"
            CHAIN_THEME_EN="unexpected scheduled execution alongside weak permissions on operational scripts or directories"
            add_anomaly "06" "$cron_p" "$cron_target_p"
            add_anomaly "03" "$(pick_random world_writable_script sticky_missing)"
            ;;
        1)
            CHAIN_NAME="F2_PROC_NET"
            CHAIN_THEME_ES="proceso en ejecución desde ruta temporal vinculado a un puerto local no documentado"
            CHAIN_THEME_EN="process running from temporary storage paired with an undocumented local listening port"
            add_anomaly "01" "$worker_p" "$worker_user_p" "$worker_loc_p"
            add_anomaly "11" "$port_p" "$(pick_random www-data auditor)"
            ;;
        2)
            CHAIN_NAME="F3_SVC_LOG"
            CHAIN_THEME_ES="servicio registrado fuera del inventario base y eventos inusuales en bitácoras"
            CHAIN_THEME_EN="unregistered service unit alongside unusual entries in system logs"
            add_anomaly "02" "$svc_p" "www-data"
            local_log_var="$(pick_random ssh_bruteforce_hit sudo_failures)"
            if [[ "$local_log_var" == "ssh_bruteforce_hit" ]]; then
                add_anomaly "10" "ssh_bruteforce_hit" "$src_ip_p" "$bad_user_p"
            else
                add_anomaly "10" "$local_log_var"
            fi
            ;;
        3)
            CHAIN_NAME="F4_SUID_TIME"
            CHAIN_THEME_ES="binario con privilegios especiales SUID y anomalías en marcas temporales"
            CHAIN_THEME_EN="unexpected SUID binary paired with timestamp discrepancies"
            add_anomaly "09" "$(pick_random local_bin_dot opt_helper var_tmp_bin)"
            add_anomaly "05" "$(pick_random backdated_2021 backdated_2022 recent_spike)"
            ;;
        4)
            CHAIN_NAME="F5_HIDDEN_CFG"
            CHAIN_THEME_ES="presencia de artefactos ocultos en rutas de trabajo y cambios en configuración local"
            CHAIN_THEME_EN="hidden artifacts in working paths alongside unauthorized local configuration edits"
            add_anomaly "04" "$(pick_random var_tmp_idx srv_cache opt_dot)"
            add_anomaly "12" "$(pick_random hosts_redirect app_debug_flag cron_allow_drift)"
            ;;
        5)
            CHAIN_NAME="F6_USER_LOG"
            CHAIN_THEME_ES="actividad inesperada en una cuenta de sistema y eventos repetidos en registros de acceso"
            CHAIN_THEME_EN="unexpected local service account activity paired with repeated access log anomalies"
            add_anomaly "07" "$(pick_random backup games)" "$acct_ip_p" "$acct_port_p"
            local_log_var="$(pick_random ssh_bruteforce_hit sudo_failures)"
            if [[ "$local_log_var" == "ssh_bruteforce_hit" ]]; then
                add_anomaly "10" "ssh_bruteforce_hit" "$src_ip_p" "$bad_user_p"
            else
                add_anomaly "10" "$local_log_var"
            fi
            ;;
    esac

elif [[ "$DIFFICULTY" == "medio" ]]; then
    chain_roll="$(rand_int 6)"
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
            add_anomaly "07" "$acct_p" "$acct_ip_p" "$acct_port_p"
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
            add_anomaly "06" "$cron_p" "$cron_target_p"
            add_anomaly "03" "$(pick_random acl_backup_write sticky_missing)"
            add_anomaly "05" "$(pick_random recent_spike future_drift)"
            ;;
        3)
            CHAIN_NAME="M4_PROC_SUID_CFG"
            CHAIN_THEME_ES="proceso no reconocido, binario SUID fuera de catálogo y alteración de configuración local"
            CHAIN_THEME_EN="unrecognized background process, out-of-inventory SUID binary, and local config changes"
            add_anomaly "01" "$worker_p" "auditor" "$worker_loc_p"
            add_anomaly "09" "$(pick_random opt_helper var_tmp_bin)"
            add_anomaly "12" "$(pick_random hosts_redirect app_debug_flag)"
            ;;
        4) emit_storyline_B ;;
        5) emit_storyline_C ;;
    esac

elif [[ "$DIFFICULTY" == "dificil" ]]; then
    chain_roll="$(rand_int 5)"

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
            add_anomaly "07" "backup" "$acct_ip_p" "$acct_port_p"
            add_anomaly "08" "sudoers_backup"
            add_anomaly "03" "acl_backup_write"
            add_anomaly "12" "app_debug_flag"
            ;;
        2)
            CHAIN_NAME="D3_CRON_PROC_SUID_TIME"
            CHAIN_THEME_ES="tarea periódica encubierta, proceso residente en memoria temporal, binario SUID inusual y manipulación de fechas"
            CHAIN_THEME_EN="covert scheduled job, memory-backed worker process, unusual SUID binary, and timestamp manipulation"
            add_anomaly "06" "$cron_p" "spool_sync"
            add_anomaly "01" "$worker_p" "www-data" "$worker_loc_p"
            add_anomaly "09" "var_tmp_bin"
            add_anomaly "05" "recent_spike"
            ;;
        3) emit_storyline_A ;;
        4) emit_storyline_E ;;
    esac

    if [[ "$CHAIN_NAME" != "STORY_E_FALSO_POSITIVO" ]]; then
        EMITTED_SCRIPT="${EMITTED_SCRIPT}"$'\n'"$(emit_false_positives)"$'\n'
    fi

else
    # EXPERTO: incidentes multi-etapa con correlación completa G9-G12, ruido y/o tampering
    chain_roll="$(rand_int 4)"
    case "$chain_roll" in
        0)
            emit_storyline_A
            add_anomaly "06" "metric-push" "opt_diag"
            add_anomaly "12" "hosts_redirect"
            ;;
        1)
            emit_storyline_B
            add_anomaly "09" "opt_helper"
            add_anomaly "05" "recent_spike"
            ;;
        2)
            emit_storyline_D
            if declare -F g12_emit_local_network_pair >/dev/null 2>&1; then
                add_raw_stage "G12-NET:Par TCP loopback 127.0.0.1:7443" "Red y correlación" \
                    "Conexión local adicional vinculada a actividad de servicio." \
                    "$(g12_emit_local_network_pair 7443 svc_ops)"
            fi
            ;;
        3)
            emit_storyline_C
            if declare -F g11_emit_log_tampering >/dev/null 2>&1; then
                add_raw_stage "G11-TAMPER:Alteración de permisos y fecha en auth.log" "Integridad y registros" \
                    "Discrepancia detectada entre bóveda externa de registros y bitácora local." \
                    "$(g11_emit_log_tampering chmod_and_timestomp)"
            fi
            ;;
    esac
    EMITTED_SCRIPT="${EMITTED_SCRIPT}"$'\n'"$(emit_false_positives)"$'\n'
fi

# Validación de invariante estricto de dificultad (defensa en profundidad)
if [[ "$DIFFICULTY" == "facil" ]]; then
    case "$CHAIN_NAME" in
        F1_*|F2_*|F3_*|F4_*|F5_*|F6_*) ;;
        *)
            echo "[!] Error interno: cadena '${CHAIN_NAME}' fuera de rango para dificultad 'facil'." >&2
            exit 1
            ;;
    esac
    if [[ "${#SELECTED_ITEMS[@]}" -ne 2 ]]; then
        echo "[!] Error interno: dificultad 'facil' debe contener exactamente 2 anomalías." >&2
        exit 1
    fi
fi

# ==============================================================================
# Inyección de módulos de conocimiento (G1-G3, G6-G12)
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
    "storyline": "${STORYLINE}",
    "seed": "${EFFECTIVE_SEED}",
    "deterministic": ${DETERMINISTIC^},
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
    "storyline": "${STORYLINE}",
    "seed": "${EFFECTIVE_SEED}",
    "deterministic": ${DETERMINISTIC^},
    "chain": "${CHAIN_NAME}",
    "anomalies": $(printf '%s\n' "${SELECTED_ITEMS[@]}" | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))'),
    "false_positives": "${FALSE_POSITIVES_DESC}"
}

with open("${RUNTIME_DIR}/last_manifest.json", "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
PYEOF

# ==============================================================================
# Generar /home/auditor/stock/asignacion_revision.txt (en staging)
# ==============================================================================
if [[ -f "${BASE_DIR}/ai/narrator.py" ]]; then
    python3 "${BASE_DIR}/ai/narrator.py"
fi

echo "Escenario preparado: ${SCENARIO_ID} (Dificultad: ${DIFFICULTY}, Storyline: ${STORYLINE}, Semilla: ${EFFECTIVE_SEED})"
