#!/usr/bin/env bash
# ==============================================================================
# SETUP AND RUN - linux-incident-lab (Lubuntu / Ubuntu)
# ==============================================================================
# Prepara el host Lubuntu para el laboratorio de investigación Blue Team:
#   1) Detecta el sistema operativo y las herramientas necesarias.
#   2) Instala los paquetes que falten (docker.io, docker-compose-plugin,
#      openssh-client, python3, iproute2, netcat-openbsd) con apt.
#   3) Habilita e inicia el servicio docker.
#   4) Agrega al usuario actual al grupo docker si aún no pertenece.
#   5) Valida los requisitos previos del proyecto (permisos, configuración local).
#   6) Ejecuta el proyecto (./lab.sh) para iniciar el menú del laboratorio.
#
# Reglas de seguridad respetadas:
#   - No usa --privileged ni expone nada a Internet.
#   - No incluye credenciales ni secretos hardcodeados.
#   - Limpia archivos temporales con trap ante errores o interrupciones.
#   - No usa 'rm -rf' destructivo; solo rm -f sobre rutas conocidas.
#
# Uso:
#   ./setup_and_run.sh          # prepara el entorno y ejecuta ./lab.sh
#   ./setup_and_run.sh --help   # explica cada paso y notas de uso
# ==============================================================================

set -Eeuo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$BASE_DIR"

TMP_DIR="$(mktemp -d /tmp/lab-setup-XXXXXX)"
CREATED_TMP=1

cleanup() {
    if [[ "$CREATED_TMP" -eq 1 && -d "$TMP_DIR" ]]; then
        rm -f "$TMP_DIR"/* 2>/dev/null || true
        rmdir "$TMP_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'cleanup; echo "[!] Interrumpido por el usuario (señal). Limpieza completada." >&2; exit 130' INT
trap 'cleanup; echo "[!] Terminado por señal. Limpieza completada." >&2; exit 143' TERM

on_error() {
    local exit_code=$?
    local line_no="${1:-desconocida}"
    echo "[!] Error detectado en la línea ${line_no} (código de salida ${exit_code})." >&2
    echo "[i] Revisa el mensaje anterior; no se ocultan errores en este script." >&2
    cleanup
    exit "$exit_code"
}
trap 'on_error $LINENO' ERR

log()  { echo "[*] $1"; }
ok()   { echo "[+] $1"; }
warn() { echo "[i] $1"; }
err()  { echo "[!] $1" >&2; }

show_help() {
    cat <<'EOF'
Uso: ./setup_and_run.sh [--help]

Qué hace este script, paso a paso:
  1. Detecta el SO y comprueba que exista apt-get (instalador de paquetes Debian/Ubuntu).
  2. Detecta qué paquetes faltan de: docker.io, docker-compose-plugin, openssh-client,
     python3, iproute2, netcat-openbsd. Solo instala los que falten (sudo apt-get).
  3. Habilita e inicia el servicio docker (systemctl enable --now docker).
  4. Si el usuario actual no pertenece al grupo docker, lo agrega (usermod -aG docker).
  5. Valida requisitos previos: docker responde, existe config/lab.conf (si no,
     copia la plantilla segura) y los scripts tienen permiso de ejecución.
  6. Ejecuta ./lab.sh (menú interactivo del laboratorio).

Notas importantes:
  - Si acabas de ser agregado al grupo docker en esta misma sesión, el cambio NO
    surte efecto hasta iniciar una nueva sesión (re-login) o ejecutar `newgrp docker`.
    El script avisa cuando esto ocurre y sigue intentando validar docker; si falla,
    vuelve a ejecutar el script tras re-login o ejecuta `newgrp docker` para continuar.
  - Este script NO contiene contraseñas ni secretos. Debes editar config/lab.conf
    y definir LAB_AUDITOR_PASS antes de iniciar un escenario (lo indica lab.sh).
  - No usa --privileged ni expone el laboratorio a Internet.
EOF
}

# Manejo de argumentos: --help/-h muestra la ayuda y termina sin tocar nada.
case "${1:-}" in
    --help|-h)
        show_help
        exit 0
        ;;
    "")
        ;;
    *)
        err "Opción desconocida: $1"
        show_help >&2
        exit 1
        ;;
esac

show_ascii_banner() {
    local banner_file="${BASE_DIR}/public/assets/aistudio/ascii-art-1797202837998_c8159d68.txt"
    if [[ -r "$banner_file" ]]; then
        cat "$banner_file"
        echo ""
    fi
    echo "========================================================================"
    echo "  linux-incident-lab :: srv-ops-01 | Blue Team / SOC L1"
    echo "========================================================================"
    echo ""
}

show_ascii_banner

# ------------------------------------------------------------------------------
# Paso 1: Detectar sistema operativo y herramientas base
# ------------------------------------------------------------------------------
log "Paso 1/6: Detectando sistema operativo y herramientas base..."

if [[ ! -r /etc/os-release ]]; then
    err "No se pudo leer /etc/os-release. Este script espera Ubuntu/Lubuntu con apt."
    exit 1
fi
# shellcheck source=/dev/null
source /etc/os-release
OS_ID="${ID:-desconocido}"
OS_PRETTY="${PRETTY_NAME:-desconocido}"
warn "Sistema detectado: ${OS_PRETTY} (ID=${OS_ID})."
if [[ "$OS_ID" != "ubuntu" && "$OS_ID" != "debian" ]]; then
    warn "Este script está pensado para Ubuntu/Lubuntu/Debian. Continuar bajo tu responsabilidad."
fi

if ! command -v apt-get >/dev/null 2>&1; then
    err "No se encontró apt-get. Este script necesita un sistema con apt (Ubuntu/Lubuntu)."
    exit 1
fi
if [[ $EUID -ne 0 ]] && ! command -v sudo >/dev/null 2>&1; then
    err "Se requieren permisos sudo (o ejecutar como root) para instalar paquetes."
    exit 1
fi
ok "Herramientas base disponibles."

# ------------------------------------------------------------------------------
# Paso 2: Instalar paquetes que falten
# ------------------------------------------------------------------------------
log "Paso 2/6: Comprobando paquetes requeridos..."

REQUIRED_PKGS=(docker.io docker-compose-plugin openssh-client python3 iproute2 netcat-openbsd)
MISSING_PKGS=()
for pkg in "${REQUIRED_PKGS[@]}"; do
    if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
        ok "Paquete presente: ${pkg}"
    else
        warn "Paquete ausente: ${pkg}"
        MISSING_PKGS+=("$pkg")
    fi
done

if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    log "Instalando paquetes ausentes: ${MISSING_PKGS[*]}"
    sudo_cmd() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }
    sudo_cmd apt-get update || warn "apt-get update devolvió un error (puede ser falta de red). Se intentará la instalación igualmente."
    for pkg in "${MISSING_PKGS[@]}"; do
        if sudo_cmd apt-get install -y "$pkg"; then
            ok "Instalado: ${pkg}"
        else
            if [[ "$pkg" == "docker.io" ]]; then
                err "No se pudo instalar ${pkg} (esencial). No se continuará sin docker."
                exit 1
            fi
            warn "No se pudo instalar ${pkg}. El laboratorio puede funcionar sin él (ver nota en el resumen)."
        fi
    done
else
    ok "Todos los paquetes requeridos ya están instalados."
fi

# ------------------------------------------------------------------------------
# Paso 3: Habilitar e iniciar docker
# ------------------------------------------------------------------------------
log "Paso 3/6: Habilitando e iniciando el servicio docker..."

if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files docker.service >/dev/null 2>&1; then
    if systemctl is-active --quiet docker 2>/dev/null; then
        ok "Servicio docker ya está activo; se omite la habilitación (sin sudo)."
    else
        sudo_cmd() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }
        if sudo_cmd systemctl enable --now docker; then
            ok "Servicio docker habilitado e iniciado."
        else
            err "No se pudo habilitar/iniciar docker. Revisa: sudo systemctl status docker"
            exit 1
        fi
    fi
else
    warn "systemctl no disponible; no se pudo habilitar docker automáticamente."
    warn "Si docker no está corriendo, inicia manualmente: sudo dockerd (o reinstala docker.io)."
fi

# ------------------------------------------------------------------------------
# Paso 4: Agregar usuario al grupo docker si no pertenece
# ------------------------------------------------------------------------------
log "Paso 4/6: Comprobando pertenencia al grupo docker..."

CURRENT_USER="${USER:-$(id -un)}"
ADDED_TO_DOCKER_GROUP=0

if id -nG "$CURRENT_USER" 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
    ok "El usuario '${CURRENT_USER}' ya pertenece al grupo docker."
else
    warn "El usuario '${CURRENT_USER}' NO pertenece al grupo docker. Agregando..."
    sudo_cmd() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }
    if sudo_cmd usermod -aG docker "$CURRENT_USER"; then
        ok "Usuario agregado al grupo docker."
        ADDED_TO_DOCKER_GROUP=1
    else
        err "No se pudo agregar al usuario al grupo docker."
        exit 1
    fi
fi

# ------------------------------------------------------------------------------
# Paso 5: Validar requisitos previos del proyecto
# ------------------------------------------------------------------------------
log "Paso 5/6: Validando requisitos previos del proyecto..."

# 5a. Docker accesible desde la sesión actual
if docker info >/dev/null 2>&1; then
    ok "Docker responde correctamente desde esta sesión."
elif [[ "$ADDED_TO_DOCKER_GROUP" -eq 1 ]]; then
    warn "Docker aún no responde desde esta sesión porque acabas de ser agregado al grupo docker."
    warn "Esto es normal: el grupo solo surte efecto en una NUEVA sesión (re-login) o con 'newgrp docker'."
    warn "El script continuará validando el resto; al terminar, ejecuta 'newgrp docker' y vuelve a ejecutar este script."
else
    err "Docker no responde. Verifica: sudo systemctl status docker / tu membresía al grupo docker."
    exit 1
fi

# 5b. Configuración local
CONF_FILE="${BASE_DIR}/config/lab.conf"
if [[ ! -f "$CONF_FILE" ]]; then
    if [[ -f "${BASE_DIR}/config/lab.conf.example" ]]; then
        cp "${BASE_DIR}/config/lab.conf.example" "$CONF_FILE"
        warn "Se creó config/lab.conf desde la plantilla segura."
        warn "Debes editar LAB_AUDITOR_PASS en ${CONF_FILE} antes de iniciar un escenario."
    else
        err "Falta config/lab.conf y no existe la plantilla config/lab.conf.example."
        exit 1
    fi
else
    ok "Configuración local presente: config/lab.conf"
fi

# 5c. Permisos de ejecución de los scripts del proyecto
SCRIPTS_TO_CHMOD=(
    lab.sh
    engine/cleanup.sh
    engine/scenario_generator.sh
    docker/entrypoint.sh
    ai/narrator.py
)
for s in "${SCRIPTS_TO_CHMOD[@]}"; do
    if [[ -f "${BASE_DIR}/${s}" ]]; then
        chmod +x "${BASE_DIR}/${s}" 2>/dev/null || true
    fi
done
shopt -s nullglob
for s in "${BASE_DIR}"/engine/catalog/*.sh "${BASE_DIR}"/docker/shims/* "${BASE_DIR}"/engine/modules/*/inject.sh "${BASE_DIR}"/engine/modules/g3_filesystem/host/*.sh; do
    chmod +x "$s" 2>/dev/null || true
done
shopt -u nullglob
ok "Permisos de ejecución verificados en scripts del proyecto."

# 5d. Validación sintáctica rápida de los scripts principales
log "Validando sintaxis de los scripts principales (bash -n)..."
SYNTAX_FILES=(
    lab.sh
    engine/cleanup.sh
    engine/scenario_generator.sh
    docker/entrypoint.sh
)
for f in "${SYNTAX_FILES[@]}"; do
    if ! bash -n "${BASE_DIR}/${f}"; then
        err "Error de sintaxis en ${f}. Corrige antes de continuar."
        exit 1
    fi
done
ok "Sintaxis válida en scripts principales."

# ------------------------------------------------------------------------------
# Paso 6: Ejecutar el proyecto
# ------------------------------------------------------------------------------
log "Paso 6/6: Iniciando el proyecto (./lab.sh)..."
echo ""
echo "========================================================================"
echo " SETUP COMPLETADO - linux-incident-lab"
echo "========================================================================"
if [[ "$ADDED_TO_DOCKER_GROUP" -eq 1 ]]; then
    echo " Nota: acabas de ser agregado al grupo docker. Si ./lab.sh falla por"
    echo " permisos, ejecuta 'newgrp docker' o inicia sesión nueva y vuelve a"
    echo " ejecutar ./setup_and_run.sh."
fi
echo " Recuerda definir LAB_AUDITOR_PASS en config/lab.conf antes de un escenario."
echo "========================================================================"
echo ""

# Limpiar el temporal ANTES de 'exec': al reemplazar este proceso por lab.sh
# el trap EXIT nunca se dispararía y el directorio quedaría residual.
cleanup
CREATED_TMP=0
exec ./lab.sh
