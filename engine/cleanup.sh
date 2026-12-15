#!/usr/bin/env bash
# ==============================================================================
# linux-incident-lab - Script de limpieza segura (Host Linux)
# ==============================================================================
# Detiene y elimina el contenedor activo y limpia archivos temporales de staging
# sin utilizar 'rm -rf' destructivo y preservando runtime/ssh_keys/ para evitar
# alertas de clave SSH en la estación cliente.
# ==============================================================================

set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONF_FILE="${BASE_DIR}/config/lab.conf"

if [[ -f "$CONF_FILE" ]]; then
    # shellcheck source=/dev/null
    source "$CONF_FILE"
fi

CONTAINER_NAME="${LAB_CONTAINER_NAME:-linux-incident-lab}"
STAGING_DIR="${BASE_DIR}/runtime/staging"
ENGINE_LOG_DIR="${BASE_DIR}/runtime/logs"
ENGINE_LOG_FILE="${ENGINE_LOG_DIR}/lab-engine.log"

mkdir -p "$ENGINE_LOG_DIR"
log_engine() {
    printf '%s [cleanup] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$ENGINE_LOG_FILE"
}

echo "[*] Iniciando limpieza segura de ${CONTAINER_NAME}..."
log_engine "Iniciando limpieza de contenedor=${CONTAINER_NAME}"

if command -v docker >/dev/null 2>&1; then
    if timeout 10 docker ps -a --format '{{.Names}}' 2>>"$ENGINE_LOG_FILE" | grep -qx "$CONTAINER_NAME"; then
        if ! timeout 15 docker stop -t 5 "$CONTAINER_NAME" >/dev/null 2>>"$ENGINE_LOG_FILE"; then
            echo "[!] Aviso: docker stop devolvió error o timeout; intentando eliminación forzada." >&2
            log_engine "WARN: docker stop falló o agotó tiempo para ${CONTAINER_NAME}"
        fi
        if ! timeout 15 docker rm -f "$CONTAINER_NAME" >/dev/null 2>>"$ENGINE_LOG_FILE"; then
            echo "[!] Error: no se pudo eliminar el contenedor '${CONTAINER_NAME}'. Revisa ${ENGINE_LOG_FILE}." >&2
            log_engine "ERROR: docker rm -f falló para ${CONTAINER_NAME}"
            exit 1
        fi
        echo "[+] Contenedor '${CONTAINER_NAME}' detenido y eliminado."
        log_engine "Contenedor ${CONTAINER_NAME} detenido y eliminado."
    else
        echo "[i] No hay contenedores activos con el nombre '${CONTAINER_NAME}'."
    fi
fi

# Limpiar únicamente archivos conocidos dentro de runtime/staging/
if [[ -d "$STAGING_DIR" ]]; then
    rm -f \
        "${STAGING_DIR}/apply_scenario.sh" \
        "${STAGING_DIR}/report_context.json" \
        "${STAGING_DIR}/asignacion_revision.txt" \
        "${STAGING_DIR}/authorized_keys"
    echo "[+] Archivos temporales de staging eliminados."
fi

# Opción opcional: --purge-keys para regenerar fingerprint SSH si se solicita explícitamente
if [[ "${1:-}" == "--purge-keys" ]]; then
    rm -f \
        "${BASE_DIR}/runtime/ssh_keys/ssh_host_ed25519_key" \
        "${BASE_DIR}/runtime/ssh_keys/ssh_host_ed25519_key.pub" \
        "${BASE_DIR}/runtime/ssh_keys/ssh_host_rsa_key" \
        "${BASE_DIR}/runtime/ssh_keys/ssh_host_rsa_key.pub"
    echo "[+] Claves persistentes de host SSH eliminadas."
fi

echo "[+] Limpieza completada."
