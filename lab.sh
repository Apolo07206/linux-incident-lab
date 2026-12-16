#!/usr/bin/env bash
# ==============================================================================
# linux-incident-lab - Lanzador principal para host Linux
# ==============================================================================
# Menú interactivo en español para preparar escenarios G5, generar el reporte
# de asignación (apagando cualquier motor de IA antes de iniciar), y levantar el
# contenedor aislado con acceso SSH restringido a la red local.
#
# Soporta también uso sin entorno gráfico (modo servidor/headless):
#   ./lab.sh                -> Menú interactivo
#   ./lab.sh --start medio  -> Prepara y arranca escenario directamente
#   ./lab.sh --stop         -> Detiene y limpia el contenedor activo
#   ./lab.sh --status       -> Muestra estado e información de conexión
# ==============================================================================

set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF_FILE="${BASE_DIR}/config/lab.conf"
CONFIG_LOADED=0

# Valores por defecto (permiten --help, --status y --stop aunque falte config/lab.conf)
LAB_CONTAINER_NAME="${LAB_CONTAINER_NAME:-linux-incident-lab}"
LAB_IMAGE_NAME="${LAB_IMAGE_NAME:-linux-incident-lab:g5}"
LAB_HOSTNAME="${LAB_HOSTNAME:-srv-ops-01}"
LAB_SSH_BIND_IP="${LAB_SSH_BIND_IP:-AUTO}"
LAB_SSH_PORT="${LAB_SSH_PORT:-2222}"
LAB_AUDITOR_USER="auditor"
LAB_AUDITOR_PASS=""
LAB_AUTHORIZED_KEY_FILE=""
LAB_SSH_KEY_ONLY="false"
LAB_MEM_LIMIT="${LAB_MEM_LIMIT:-768m}"
LAB_MEM_SWAP_LIMIT="${LAB_MEM_SWAP_LIMIT:-1024m}"
LAB_CPU_LIMIT="${LAB_CPU_LIMIT:-1.0}"
LAB_PIDS_LIMIT="${LAB_PIDS_LIMIT:-256}"
AI_ENGINE="${AI_ENGINE:-none}"
LAB_CLEAN_ON_EXIT="${LAB_CLEAN_ON_EXIT:-false}"
# Módulos de conocimiento activos (además del núcleo G5 siempre activo)
# g1=kernel/modos/syscalls, g2=configuración del sistema, g3=filesystem/montajes,
# g6=paquetes/repositorios, g7=logs (extensiones), g8=arranque/recuperación
LAB_ACTIVE_MODULES="${LAB_ACTIVE_MODULES:-g1,g2,g3,g6,g7,g8,g9,g10,g11,g12}"
LAB_STORYLINE="${LAB_STORYLINE:-auto}"
LAB_SEED="${LAB_SEED:-}"
# Directorio del host Linux con una imagen de evidencia montada (solo lectura)
# para prácticas G3. Vacío por defecto (sin montaje de evidencia).
LAB_EVIDENCE_HOST_DIR="${LAB_EVIDENCE_HOST_DIR:-}"

MIN_RECOMMENDED_MEM_MB=768
MIN_RECOMMENDED_SWAP_MB=1024
MIN_RECOMMENDED_PIDS=256

ACTIVE_TMP_STAGE=""
PENDING_CONTAINER=""
RESOURCE_FLOOR_WARNINGS=()

parse_size_mb() {
    local raw="${1,,}"
    raw="${raw//[[:space:]]/}"
    if [[ "$raw" =~ ^([0-9]+)g(b)?$ ]]; then
        echo $(( ${BASH_REMATCH[1]} * 1024 ))
    elif [[ "$raw" =~ ^([0-9]+)m(b)?$ ]]; then
        echo "${BASH_REMATCH[1]}"
    elif [[ "$raw" =~ ^([0-9]+)k(b)?$ ]]; then
        echo $(( ${BASH_REMATCH[1]} / 1024 ))
    elif [[ "$raw" =~ ^([0-9]+)$ ]]; then
        echo $(( ${BASH_REMATCH[1]} / 1048576 ))
    else
        echo 0
    fi
}

apply_runtime_vars() {
    CONTAINER_NAME="${LAB_CONTAINER_NAME:-linux-incident-lab}"
    IMAGE_NAME="${LAB_IMAGE_NAME:-linux-incident-lab:g5}"
    HOSTNAME_LAB="${LAB_HOSTNAME:-srv-ops-01}"
    SSH_PORT="${LAB_SSH_PORT:-2222}"
    AUDITOR_USER="${LAB_AUDITOR_USER:-auditor}"
    AUDITOR_PASS="${LAB_AUDITOR_PASS:-}"
    AUTHORIZED_KEY_FILE="${LAB_AUTHORIZED_KEY_FILE:-}"
    SSH_KEY_ONLY="${LAB_SSH_KEY_ONLY:-false}"
    ACTIVE_MODULES="${LAB_ACTIVE_MODULES:-g1,g2,g3,g6,g7,g8,g9,g10,g11,g12}"
    STORYLINE="${LAB_STORYLINE:-auto}"
    SEED_LAB="${LAB_SEED:-}"
    EVIDENCE_HOST_DIR="${LAB_EVIDENCE_HOST_DIR:-}"
    CPU_LIMIT="${LAB_CPU_LIMIT:-1.0}"

    local raw_mem="${LAB_MEM_LIMIT:-768m}"
    local raw_swap="${LAB_MEM_SWAP_LIMIT:-1024m}"
    local raw_pids="${LAB_PIDS_LIMIT:-256}"
    RESOURCE_FLOOR_WARNINGS=()

    local mem_mb swap_mb
    mem_mb="$(parse_size_mb "$raw_mem")"
    if [[ "$mem_mb" -lt "$MIN_RECOMMENDED_MEM_MB" ]]; then
        MEM_LIMIT="${MIN_RECOMMENDED_MEM_MB}m"
        mem_mb="$MIN_RECOMMENDED_MEM_MB"
        RESOURCE_FLOOR_WARNINGS+=("LAB_MEM_LIMIT (${raw_mem}) es inferior al mínimo recomendado; aplicando piso ${MEM_LIMIT}.")
    else
        MEM_LIMIT="$raw_mem"
    fi

    swap_mb="$(parse_size_mb "$raw_swap")"
    if [[ "$swap_mb" -lt "$MIN_RECOMMENDED_SWAP_MB" ]]; then
        SWAP_LIMIT="${MIN_RECOMMENDED_SWAP_MB}m"
        swap_mb="$MIN_RECOMMENDED_SWAP_MB"
        RESOURCE_FLOOR_WARNINGS+=("LAB_MEM_SWAP_LIMIT (${raw_swap}) es inferior al mínimo recomendado; aplicando piso ${SWAP_LIMIT}.")
    else
        SWAP_LIMIT="$raw_swap"
    fi

    if [[ "$swap_mb" -lt "$mem_mb" ]]; then
        SWAP_LIMIT="${mem_mb}m"
        RESOURCE_FLOOR_WARNINGS+=("LAB_MEM_SWAP_LIMIT (${raw_swap}) no puede ser menor que LAB_MEM_LIMIT; ajustando swap a ${SWAP_LIMIT}.")
    fi

    if ! [[ "$raw_pids" =~ ^[0-9]+$ ]] || [[ "$raw_pids" -lt "$MIN_RECOMMENDED_PIDS" ]]; then
        PIDS_LIMIT="$MIN_RECOMMENDED_PIDS"
        RESOURCE_FLOOR_WARNINGS+=("LAB_PIDS_LIMIT (${raw_pids}) es inferior al mínimo recomendado; aplicando piso ${PIDS_LIMIT}.")
    else
        PIDS_LIMIT="$raw_pids"
    fi
}

apply_runtime_vars

cleanup_launch_artifacts() {
    if [[ -n "${ACTIVE_TMP_STAGE:-}" && -d "${ACTIVE_TMP_STAGE}" ]]; then
        rm -f \
            "${ACTIVE_TMP_STAGE}/lab-auth/auditor.pass" \
            "${ACTIVE_TMP_STAGE}/lab-auth/authorized_keys" \
            "${ACTIVE_TMP_STAGE}/lab-init/apply_scenario.sh" \
            "${ACTIVE_TMP_STAGE}/lab-init/asignacion_revision.txt" 2>/dev/null || true
        rmdir \
            "${ACTIVE_TMP_STAGE}/lab-auth" \
            "${ACTIVE_TMP_STAGE}/lab-init" \
            "${ACTIVE_TMP_STAGE}" 2>/dev/null || true
        ACTIVE_TMP_STAGE=""
    fi

    if [[ -n "${PENDING_CONTAINER:-}" ]] && command -v docker >/dev/null 2>&1; then
        docker rm -f "$PENDING_CONTAINER" >/dev/null 2>&1 || true
        PENDING_CONTAINER=""
    fi
}

trap cleanup_launch_artifacts EXIT INT TERM

load_config() {
    local mode="${1:-optional}"
    if [[ -f "$CONF_FILE" ]]; then
        # shellcheck source=/dev/null
        source "$CONF_FILE"
        CONFIG_LOADED=1
    elif [[ "$mode" == "required" ]]; then
        echo "[!] No se encontró ${CONF_FILE}." >&2
        echo "[i] Crea tu configuración local desde la plantilla y define LAB_AUDITOR_PASS:" >&2
        echo "    cp config/lab.conf.example config/lab.conf" >&2
        return 1
    fi
    apply_runtime_vars
    if [[ "$CONFIG_LOADED" -eq 1 && ${#RESOURCE_FLOOR_WARNINGS[@]} -gt 0 ]]; then
        local w
        for w in "${RESOURCE_FLOOR_WARNINGS[@]}"; do
            echo "[i] Aviso: ${w}" >&2
        done
    fi
}

show_help() {
    echo "Uso: $0 [--start facil|medio|dificil|experto [auto|A|B|C|D|E] [--seed VALOR] | --stop | --status | --help]"
}

show_ascii_banner() {
    local banner_file="${BASE_DIR}/public/assets/aistudio/ascii-art-1797202837998_c8159d68.txt"
    if [[ -r "$banner_file" ]]; then
        cat "$banner_file"
        echo ""
    fi
    echo "========================================================================"
    echo "  linux-incident-lab :: srv-ops-01 | Blue Team / SOC L1"
    echo "========================================================================"
}

# Detectar IP LAN principal del host Linux cuando LAB_SSH_BIND_IP="AUTO"
resolve_bind_ip() {
    local cfg_ip="${LAB_SSH_BIND_IP:-AUTO}"
    if [[ "$cfg_ip" != "AUTO" && -n "$cfg_ip" ]]; then
        echo "$cfg_ip"
        return 0
    fi
    local ip_detected=""
    ip_detected="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
    if [[ -z "$ip_detected" ]]; then
        ip_detected="$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}' || true)"
    fi
    if [[ -z "$ip_detected" ]]; then
        ip_detected="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
    fi
    if [[ -z "$ip_detected" ]]; then
        ip_detected="127.0.0.1"
    fi
    echo "$ip_detected"
}

check_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        echo "[!] Docker no está instalado o no está en el PATH." >&2
        return 1
    fi
    if ! docker info >/dev/null 2>&1; then
        echo "[!] No se pudo conectar al demonio de Docker. Verifica que esté activo y que tu usuario pertenezca al grupo 'docker'." >&2
        return 1
    fi
    return 0
}

ensure_image() {
    if ! docker image inspect "$IMAGE_NAME" >/dev/null 2>&1; then
        echo "[*] Construyendo imagen Docker '${IMAGE_NAME}' por primera vez..."
        docker build -t "$IMAGE_NAME" -f "${BASE_DIR}/docker/Dockerfile" "$BASE_DIR"
        echo "[+] Imagen construida correctamente."
    fi
}

validate_public_key_file() {
    local key_file="$1"

    if [[ -z "$key_file" ]]; then
        echo "[!] Error: LAB_AUTHORIZED_KEY_FILE debe estar definido cuando LAB_SSH_KEY_ONLY=\"true\"." >&2
        return 1
    fi
    if [[ ! -f "$key_file" ]]; then
        echo "[!] Error: no se encontró el archivo de clave pública SSH en '${key_file}'." >&2
        return 1
    fi
    if [[ ! -r "$key_file" ]]; then
        echo "[!] Error: no hay permisos de lectura sobre el archivo de clave pública '${key_file}'." >&2
        return 1
    fi
    if [[ ! -s "$key_file" ]]; then
        echo "[!] Error: el archivo de clave pública '${key_file}' está vacío." >&2
        return 1
    fi
    if grep -q "PRIVATE KEY" "$key_file" 2>/dev/null; then
        echo "[!] Error: LAB_AUTHORIZED_KEY_FILE apunta a una clave privada. Debe apuntar a la clave pública (.pub)." >&2
        return 1
    fi

    if command -v ssh-keygen >/dev/null 2>&1; then
        if ! ssh-keygen -l -f "$key_file" >/dev/null 2>&1; then
            echo "[!] Error: el archivo '${key_file}' no contiene una clave pública SSH válida." >&2
            return 1
        fi
    fi

    if ! python3 - "$key_file" <<'PYEOF'
import base64
import struct
import sys

allowed = {
    b"ssh-ed25519",
    b"ssh-rsa",
    b"ecdsa-sha2-nistp256",
    b"ecdsa-sha2-nistp384",
    b"ecdsa-sha2-nistp521",
    b"sk-ssh-ed25519@openssh.com",
    b"sk-ecdsa-sha2-nistp256@openssh.com",
}

path = sys.argv[1]
valid_count = 0

with open(path, "r", encoding="utf-8", errors="strict") as f:
    for raw in f:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        key_type = None
        b64_blob = None
        for idx, token in enumerate(parts):
            if token.encode("ascii", errors="ignore") in allowed and idx + 1 < len(parts):
                key_type = token.encode("ascii")
                b64_blob = parts[idx + 1]
                break
        if not key_type or not b64_blob:
            continue
        try:
            decoded = base64.b64decode(b64_blob, validate=True)
            if len(decoded) < 16:
                continue
            (wire_len,) = struct.unpack(">I", decoded[:4])
            wire_type = decoded[4:4 + wire_len]
            if wire_type == key_type:
                valid_count += 1
        except Exception:
            continue

sys.exit(0 if valid_count > 0 else 1)
PYEOF
    then
        echo "[!] Error: '${key_file}' no contiene ninguna clave pública SSH válida (formato OpenSSH .pub)." >&2
        return 1
    fi

    return 0
}

validate_credentials() {
    if [[ "${AUDITOR_USER}" != "auditor" ]]; then
        echo "[!] Error: en esta versión G5 el usuario del laboratorio es fijo ('auditor'). Ajusta LAB_AUDITOR_USER=\"auditor\" en config/lab.conf." >&2
        return 1
    fi

    if [[ -z "${AUDITOR_PASS//[[:space:]]/}" || "${AUDITOR_PASS}" == "CAMBIA_ESTA_CONTRASENA_LOCAL" ]]; then
        echo "[!] Error: LAB_AUDITOR_PASS no está configurada, está vacía o solo contiene espacios en config/lab.conf." >&2
        echo "[i] Edita config/lab.conf y asigna una contraseña fuerte en LAB_AUDITOR_PASS antes de iniciar." >&2
        return 1
    fi

    if [[ "$AUDITOR_PASS" == *$'\n'* || "$AUDITOR_PASS" == *$'\r'* ]]; then
        echo "[!] Error: LAB_AUDITOR_PASS no puede contener saltos de línea." >&2
        return 1
    fi

    if [[ "$SSH_KEY_ONLY" == "true" ]]; then
        validate_public_key_file "$AUTHORIZED_KEY_FILE" || return 1
    elif [[ -n "$AUTHORIZED_KEY_FILE" ]]; then
        validate_public_key_file "$AUTHORIZED_KEY_FILE" || return 1
    fi

    return 0
}

launch_scenario() {
    local difficulty="$1"
    local cli_storyline="${2:-}"
    local cli_seed="${3:-}"

    # Validar dificultad antes de tocar configuración o limpiar contenedor activo
    case "$difficulty" in
        facil|medio|dificil|experto) ;;
        *)
            echo "[!] Error: dificultad no válida '${difficulty}'. Los únicos valores válidos son: facil, medio, dificil, experto." >&2
            return 1
            ;;
    esac

    load_config required || return 1
    validate_credentials || return 1
    check_docker || return 1
    ensure_image

    local storyline="${cli_storyline:-${STORYLINE:-auto}}"
    case "$storyline" in
        auto|A|B|C|D|E) ;;
        *) storyline="auto" ;;
    esac
    if [[ "$difficulty" == "facil" && "$storyline" != "auto" ]]; then
        echo "[!] Aviso: en dificultad 'facil' solo se permiten escenarios de nivel fácil; ignorando storyline '${storyline}'." >&2
        storyline="auto"
    fi

    local seed_value="${cli_seed:-${SEED_LAB:-}}"

    mkdir -p "${BASE_DIR}/runtime/ssh_keys" "${BASE_DIR}/runtime/staging"

    local bind_ip
    bind_ip="$(resolve_bind_ip)"

    echo ""
    show_ascii_banner
    echo "[*] Limpiando instancia previa..."
    bash "${BASE_DIR}/engine/cleanup.sh"

    echo "[*] Generando escenario (dificultad: ${difficulty}, storyline: ${storyline}, semilla: ${seed_value:-aleatoria}, módulos: ${ACTIVE_MODULES})..."
    bash "${BASE_DIR}/engine/scenario_generator.sh" "$difficulty" "$ACTIVE_MODULES" "$storyline" "$seed_value"

    # En este punto cualquier proceso de redacción/IA ya terminó y liberó la RAM.
    if [[ ! -f "${BASE_DIR}/runtime/staging/apply_scenario.sh" ]] || \
       [[ ! -f "${BASE_DIR}/runtime/staging/asignacion_revision.txt" ]]; then
        echo "[!] Error: faltan archivos preparados del escenario en runtime/staging/." >&2
        return 1
    fi

    echo "[*] Creando contenedor endurecido (sin --privileged, límite RAM ${MEM_LIMIT})..."
    local create_args=(
        --name "$CONTAINER_NAME"
        --hostname "$HOSTNAME_LAB"
        --memory="$MEM_LIMIT"
        --memory-swap="$SWAP_LIMIT"
        --cpus="$CPU_LIMIT"
        --pids-limit="$PIDS_LIMIT"
        --ulimit nofile=1024:4096
        --cap-drop=ALL
        --cap-add=CHOWN
        --cap-add=DAC_OVERRIDE
        --cap-add=FOWNER
        --cap-add=SETGID
        --cap-add=SETUID
        --cap-add=SYS_CHROOT
        --cap-add=AUDIT_WRITE
        --cap-add=KILL
        -p "${bind_ip}:${SSH_PORT}:22"
        -v "${BASE_DIR}/runtime/ssh_keys:/etc/ssh/host_keys_persist"
        -e "LAB_SSH_KEY_ONLY=${SSH_KEY_ONLY}"
    )
    # Módulo G3: exponer imagen de evidencia del host de forma de solo lectura
    if [[ -n "${EVIDENCE_HOST_DIR:-}" && -d "${EVIDENCE_HOST_DIR}" ]]; then
        create_args+=( -v "${EVIDENCE_HOST_DIR}:/mnt/evidencia:ro" )
    fi
    if ! docker create "${create_args[@]}" "$IMAGE_NAME" >/dev/null; then
        echo "[!] Error: no se pudo crear el contenedor '${CONTAINER_NAME}'." >&2
        return 1
    fi
    PENDING_CONTAINER="$CONTAINER_NAME"

    # Preparar artefactos y credenciales efímeras con permisos restrictivos (600/700)
    ACTIVE_TMP_STAGE="$(umask 077 && mktemp -d)"
    local key_installed="false"

    (
        umask 077
        mkdir -p "${ACTIVE_TMP_STAGE}/lab-init" "${ACTIVE_TMP_STAGE}/lab-auth"
        cp "${BASE_DIR}/runtime/staging/apply_scenario.sh" "${ACTIVE_TMP_STAGE}/lab-init/apply_scenario.sh"
        cp "${BASE_DIR}/runtime/staging/asignacion_revision.txt" "${ACTIVE_TMP_STAGE}/lab-init/asignacion_revision.txt"
        chmod 700 "${ACTIVE_TMP_STAGE}/lab-init/apply_scenario.sh"
        chmod 644 "${ACTIVE_TMP_STAGE}/lab-init/asignacion_revision.txt"

        touch "${ACTIVE_TMP_STAGE}/lab-auth/auditor.pass"
        chmod 600 "${ACTIVE_TMP_STAGE}/lab-auth/auditor.pass"
        # printf es builtin de Bash: evita exponer la contraseña en argumentos de procesos
        printf '%s\n' "${AUDITOR_PASS}" > "${ACTIVE_TMP_STAGE}/lab-auth/auditor.pass"
    )

    if [[ -n "$AUTHORIZED_KEY_FILE" ]]; then
        (
            umask 077
            cp "$AUTHORIZED_KEY_FILE" "${ACTIVE_TMP_STAGE}/lab-auth/authorized_keys"
            chmod 600 "${ACTIVE_TMP_STAGE}/lab-auth/authorized_keys"
        )
        key_installed="true"
    fi

    if ! docker cp "${ACTIVE_TMP_STAGE}/lab-init" "${CONTAINER_NAME}:/run/lab-init"; then
        echo "[!] Error: falló la copia de artefactos de escenario al contenedor." >&2
        cleanup_launch_artifacts
        return 1
    fi

    if ! docker cp "${ACTIVE_TMP_STAGE}/lab-auth" "${CONTAINER_NAME}:/run/lab-auth"; then
        echo "[!] Error: falló la copia de credenciales temporales al contenedor." >&2
        cleanup_launch_artifacts
        return 1
    fi

    # Eliminar los archivos temporales del host inmediatamente tras docker cp
    rm -f \
        "${ACTIVE_TMP_STAGE}/lab-auth/auditor.pass" \
        "${ACTIVE_TMP_STAGE}/lab-auth/authorized_keys" \
        "${ACTIVE_TMP_STAGE}/lab-init/apply_scenario.sh" \
        "${ACTIVE_TMP_STAGE}/lab-init/asignacion_revision.txt" 2>/dev/null || true
    rmdir \
        "${ACTIVE_TMP_STAGE}/lab-auth" \
        "${ACTIVE_TMP_STAGE}/lab-init" \
        "${ACTIVE_TMP_STAGE}" 2>/dev/null || true
    ACTIVE_TMP_STAGE=""

    # Una vez que el contenedor recibe docker start, NO se elimina automáticamente
    # si falla o se detiene, para permitir inspeccionar docker ps -a y docker logs.
    PENDING_CONTAINER=""

    echo "[*] Iniciando servidor del laboratorio..."
    if ! docker start "$CONTAINER_NAME" >/dev/null; then
        echo "[!] Error: no se pudo iniciar el contenedor '${CONTAINER_NAME}'." >&2
        docker logs "$CONTAINER_NAME" 2>/dev/null || true
        cleanup_launch_artifacts
        return 1
    fi

    echo "[*] Esperando inicialización interna (sshd, escenario y telemetría)..."
    local ready=0
    local i
    for i in $(seq 1 60); do
        if ! docker ps --format '{{.Names}}' | grep -qx "$CONTAINER_NAME"; then
            echo "[!] El contenedor se detuvo durante el arranque. Inspecciona 'docker ps -a' y 'docker logs ${CONTAINER_NAME}'. Últimos logs:" >&2
            docker logs "$CONTAINER_NAME" 2>/dev/null || true
            cleanup_launch_artifacts
            return 1
        fi
        if docker exec "$CONTAINER_NAME" test -f /run/lab-ready >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 0.5
    done

    if [[ "$ready" -ne 1 ]]; then
        echo "[!] Aviso: el contenedor sigue activo, pero superó el tiempo de espera de /run/lab-ready." >&2
        echo "[i] Revisa 'docker logs ${CONTAINER_NAME}' si la sesión SSH tarda en responder." >&2
    fi

    echo ""
    echo "========================================================================"
    echo " LABORATORIO ACTIVO Y LISTO PARA INVESTIGACIÓN REMOTA (SOC L1 - G5)"
    echo "========================================================================"
    echo " Conéctate desde tu estación de análisis ejecutando:"
    echo ""
    echo "   ssh ${AUDITOR_USER}@${bind_ip} -p ${SSH_PORT}"
    echo ""
    if [[ "$SSH_KEY_ONLY" == "true" && "$key_installed" == "true" ]]; then
        echo " Autenticación      : Solo clave SSH autorizada"
    elif [[ "$key_installed" == "true" ]]; then
        echo " Autenticación      : Clave SSH configurada o contraseña de config/lab.conf"
    else
        echo " Autenticación      : Contraseña configurada en config/lab.conf"
    fi
    local effective_seed="${seed_value:-aleatoria}"
    if [[ -f "${BASE_DIR}/runtime/staging/report_context.json" ]]; then
        effective_seed="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("seed",""))' "${BASE_DIR}/runtime/staging/report_context.json" 2>/dev/null || echo "${effective_seed}")"
    fi
    echo " Dificultad / Seed  : ${difficulty} | ${effective_seed}"
    echo " Orden de trabajo   : ~/stock/asignacion_revision.txt"
    echo " Estado IA local    : Apagada (0 MB en uso durante la investigación)"
    echo " Para detener luego : ./lab.sh --stop"
    echo "========================================================================"
    echo ""
}

show_lab_info() {
    load_config optional
    local bind_ip
    bind_ip="$(resolve_bind_ip)"

    echo ""
    echo "========================================================================"
    echo " INFORMACIÓN DEL LABORATORIO - linux-incident-lab (G5)"
    echo "========================================================================"
    echo " Enfoque       : Investigación defensiva Blue Team / SOC L1 (sin CTF)"
    if [[ $CONFIG_LOADED -eq 1 ]]; then
        echo " Configuración : ${CONF_FILE}"
    else
        echo " Configuración : No creada aún (usando valores predeterminados; copia config/lab.conf.example)"
    fi
    echo " Contenedor    : ${CONTAINER_NAME} (${IMAGE_NAME})"
    echo " Límite RAM    : ${MEM_LIMIT} | Swap: ${SWAP_LIMIT} | CPU: ${CPU_LIMIT} | PIDs: ${PIDS_LIMIT}"
    echo " Acceso SSH    : ssh ${AUDITOR_USER}@${bind_ip} -p ${SSH_PORT}"
    echo " Motor reporte : ${AI_ENGINE:-none}"
    echo ""
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        if docker ps --format '{{.Names}}' | grep -qx "$CONTAINER_NAME"; then
            echo " Estado actual : EN EJECUCIÓN"
            docker stats --no-stream --format " Consumo real  : RAM {{.MemUsage}} | CPU {{.CPUPerc}}" "$CONTAINER_NAME" 2>/dev/null || true
        else
            echo " Estado actual : DETENIDO"
        fi
    else
        echo " Estado actual : Docker no disponible o sin permisos"
    fi
    echo "========================================================================"
    echo ""
}

menu_difficulty() {
    while true; do
        echo ""
        echo "¿Qué dificultad deseas?"
        echo ""
        echo "1. Fácil."
        echo "2. Medio."
        echo "3. Difícil."
        echo "4. Experto (correlación G9-G12 y posible manipulación de evidencias)."
        echo ""
        read -r -p "Selecciona una opción [1-4]: " diff_choice
        case "$diff_choice" in
            1) launch_scenario "facil" || true; break ;;
            2) launch_scenario "medio" || true; break ;;
            3) launch_scenario "dificil" || true; break ;;
            4) launch_scenario "experto" || true; break ;;
            *) echo "[!] Opción no válida. Elige 1, 2, 3 o 4." ;;
        esac
    done
}

interactive_menu() {
    load_config optional
    show_ascii_banner
    while true; do
        echo ""
        echo "=========================================="
        echo " linux-incident-lab"
        echo "=========================================="
        echo ""
        echo "1. Nuevo laboratorio de investigación."
        echo "2. Consultar información del laboratorio."
        echo "3. Salir."
        echo ""
        read -r -p "Selecciona una opción [1-3]: " choice
        case "$choice" in
            1)
                menu_difficulty
                ;;
            2)
                show_lab_info
                ;;
            3)
                echo "[i] Saliendo del menú. El laboratorio permanece activo en segundo plano."
                echo "[i] Cuando termines tu investigación, deténlo con: ./lab.sh --stop"
                exit 0
                ;;
            *)
                echo "[!] Opción no válida. Elige 1, 2 o 3."
                ;;
        esac
    done
}

# Manejo opcional de argumentos para ejecución directa/headless en servidor
case "${1:-}" in
    "")
        interactive_menu
        ;;
    --start)
        shift
        start_diff=""
        start_story=""
        start_seed=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --seed)
                    shift
                    if [[ $# -eq 0 ]]; then
                        echo "[!] Error: --seed requiere un valor." >&2
                        exit 1
                    fi
                    start_seed="$1"
                    ;;
                --seed=*)
                    start_seed="${1#--seed=}"
                    ;;
                *)
                    if [[ -z "$start_diff" ]]; then
                        start_diff="$1"
                    elif [[ -z "$start_story" ]]; then
                        start_story="$1"
                    else
                        echo "[!] Argumento inesperado en --start: $1" >&2
                        show_help >&2
                        exit 1
                    fi
                    ;;
            esac
            shift
        done
        launch_scenario "${start_diff:-facil}" "$start_story" "$start_seed"
        ;;
    --stop)
        bash "${BASE_DIR}/engine/cleanup.sh"
        ;;
    --status)
        show_lab_info
        ;;
    --help|-h)
        show_help
        ;;
    *)
        echo "Opción desconocida: $1" >&2
        show_help >&2
        exit 1
        ;;
esac
