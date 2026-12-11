#!/usr/bin/env bash
# ==============================================================================
# linux-incident-lab - Script de limpieza segura (Host Lubuntu)
# ==============================================================================
# Detiene y elimina el contenedor activo y limpia archivos temporales de staging
# sin utilizar 'rm -rf' destructivo y preservando runtime/ssh_keys/ para evitar
# alertas de clave SSH en la máquina Acer.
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

echo "[*] Iniciando limpieza segura de ${CONTAINER_NAME}..."

if command -v docker >/dev/null 2>&1; then
    if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER_NAME"; then
        docker stop "$CONTAINER_NAME" >/dev/null 2>&1 || true
        docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
        echo "[+] Contenedor '${CONTAINER_NAME}' detenido y eliminado."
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
