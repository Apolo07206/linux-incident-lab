#!/usr/bin/env bash
# ==============================================================================
# SETUP AND RUN - linux-incident-lab (Linux Host)
# ==============================================================================
# Prepara cualquier host Linux con Docker para el laboratorio Blue Team:
#   1) Detecta el sistema Linux, gestor de paquetes y herramientas presentes.
#   2) Verifica/instala dependencias faltantes (docker, openssh-client, python3,
#      iproute2, netcat) usando el gestor de la distribución (apt, dnf, yum,
#      pacman, zypper o apk) cuando es necesario.
#   3) Habilita e inicia el servicio docker (systemd / OpenRC / SysV).
#   4) Agrega al usuario actual al grupo docker si existe y aún no pertenece.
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

sudo_cmd() {
    if [[ $EUID -eq 0 ]]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        err "Se requieren permisos root o 'sudo' para ejecutar: $*"
        return 1
    fi
}

show_help() {
    cat <<'EOF'
Uso: ./setup_and_run.sh [--help]

Qué hace este script, paso a paso:
  1. Detecta el host Linux y el gestor de paquetes disponible (apt-get, dnf,
     yum, pacman, zypper o apk). Si Docker y las herramientas ya están
     instaladas, funciona incluso sin gestor de paquetes soportado.
  2. Comprueba comandos requeridos (docker, ssh, python3, ip, nc) e instala
     únicamente lo que falte cuando la distribución usa un gestor soportado.
  3. Habilita e inicia el demonio docker (systemd, OpenRC o SysVinit).
  4. Si existe el grupo 'docker' y el usuario actual no pertenece, lo agrega.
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
# Paso 1: Detectar sistema Linux y gestor de paquetes
# ------------------------------------------------------------------------------
log "Paso 1/6: Detectando entorno Linux y herramientas base..."

if [[ "$(uname -s)" != "Linux" ]]; then
    err "Este laboratorio requiere un host Linux con Docker."
    exit 1
fi

OS_ID="linux"
OS_PRETTY="$(uname -sr)"
if [[ -r /etc/os-release ]]; then
    # shellcheck source=/dev/null
    source /etc/os-release
    OS_ID="${ID:-linux}"
    OS_PRETTY="${PRETTY_NAME:-$OS_PRETTY}"
fi
warn "Sistema detectado: ${OS_PRETTY} (ID=${OS_ID})."

PKG_MGR="none"
if command -v apt-get >/dev/null 2>&1; then
    PKG_MGR="apt"
elif command -v dnf >/dev/null 2>&1; then
    PKG_MGR="dnf"
elif command -v yum >/dev/null 2>&1; then
    PKG_MGR="yum"
elif command -v pacman >/dev/null 2>&1; then
    PKG_MGR="pacman"
elif command -v zypper >/dev/null 2>&1; then
    PKG_MGR="zypper"
elif command -v apk >/dev/null 2>&1; then
    PKG_MGR="apk"
fi
ok "Gestor de paquetes detectado: ${PKG_MGR}"

# ------------------------------------------------------------------------------
# Paso 2: Comprobar herramientas requeridas e instalar faltantes si aplica
# ------------------------------------------------------------------------------
log "Paso 2/6: Comprobando herramientas requeridas..."

MISSING_CMDS=()
command -v docker >/dev/null 2>&1 || MISSING_CMDS+=(docker)
command -v ssh >/dev/null 2>&1 || MISSING_CMDS+=(ssh)
command -v python3 >/dev/null 2>&1 || MISSING_CMDS+=(python3)
command -v ip >/dev/null 2>&1 || MISSING_CMDS+=(ip)
if ! command -v nc >/dev/null 2>&1 && ! command -v ncat >/dev/null 2>&1; then
    MISSING_CMDS+=(nc)
fi

if [[ ${#MISSING_CMDS[@]} -eq 0 ]]; then
    ok "Todas las herramientas necesarias ya están disponibles (docker, ssh, python3, ip, nc)."
else
    warn "Herramientas ausentes: ${MISSING_CMDS[*]}"
    if [[ "$PKG_MGR" == "none" ]]; then
        if printf '%s\n' "${MISSING_CMDS[@]}" | grep -qxE 'docker|python3'; then
            err "Faltan herramientas esenciales (${MISSING_CMDS[*]}) y no se detectó un gestor soportado."
            err "Instala Docker, Python 3, OpenSSH client e iproute2 con el gestor de tu distro y reintenta."
            exit 1
        fi
        warn "Sin gestor de paquetes soportado; continuando con las herramientas opcionales ausentes."
    else
        PKGS_TO_INSTALL=()
        for cmd_need in "${MISSING_CMDS[@]}"; do
            case "${PKG_MGR}:${cmd_need}" in
                apt:docker)     PKGS_TO_INSTALL+=(docker.io) ;;
                apt:ssh)        PKGS_TO_INSTALL+=(openssh-client) ;;
                apt:python3)    PKGS_TO_INSTALL+=(python3) ;;
                apt:ip)         PKGS_TO_INSTALL+=(iproute2) ;;
                apt:nc)         PKGS_TO_INSTALL+=(netcat-openbsd) ;;
                dnf:docker|yum:docker)   PKGS_TO_INSTALL+=(docker) ;;
                dnf:ssh|yum:ssh)         PKGS_TO_INSTALL+=(openssh-clients) ;;
                dnf:python3|yum:python3) PKGS_TO_INSTALL+=(python3) ;;
                dnf:ip|yum:ip)           PKGS_TO_INSTALL+=(iproute) ;;
                dnf:nc|yum:nc)           PKGS_TO_INSTALL+=(nmap-ncat) ;;
                pacman:docker)  PKGS_TO_INSTALL+=(docker) ;;
                pacman:ssh)     PKGS_TO_INSTALL+=(openssh) ;;
                pacman:python3) PKGS_TO_INSTALL+=(python) ;;
                pacman:ip)      PKGS_TO_INSTALL+=(iproute2) ;;
                pacman:nc)      PKGS_TO_INSTALL+=(openbsd-netcat) ;;
                zypper:docker)  PKGS_TO_INSTALL+=(docker) ;;
                zypper:ssh)     PKGS_TO_INSTALL+=(openssh) ;;
                zypper:python3) PKGS_TO_INSTALL+=(python3) ;;
                zypper:ip)      PKGS_TO_INSTALL+=(iproute2) ;;
                zypper:nc)      PKGS_TO_INSTALL+=(netcat-openbsd) ;;
                apk:docker)     PKGS_TO_INSTALL+=(docker) ;;
                apk:ssh)        PKGS_TO_INSTALL+=(openssh-client) ;;
                apk:python3)    PKGS_TO_INSTALL+=(python3) ;;
                apk:ip)         PKGS_TO_INSTALL+=(iproute2) ;;
                apk:nc)         PKGS_TO_INSTALL+=(netcat-openbsd) ;;
            esac
        done

        if [[ ${#PKGS_TO_INSTALL[@]} -gt 0 ]]; then
            log "Instalando paquetes faltantes (${PKG_MGR}): ${PKGS_TO_INSTALL[*]}"
            case "$PKG_MGR" in
                apt)
                    sudo_cmd apt-get update || warn "apt-get update devolvió un error (puede ser falta de red). Se intentará la instalación igualmente."
                    for pkg in "${PKGS_TO_INSTALL[@]}"; do
                        if sudo_cmd apt-get install -y "$pkg"; then
                            ok "Instalado: ${pkg}"
                        elif [[ "$pkg" == "docker.io" ]]; then
                            err "No se pudo instalar ${pkg} (esencial)."
                            exit 1
                        else
                            warn "No se pudo instalar ${pkg}; continuando."
                        fi
                    done
                    ;;
                dnf)
                    sudo_cmd dnf install -y "${PKGS_TO_INSTALL[@]}" || {
                        if ! command -v docker >/dev/null 2>&1; then exit 1; fi
                        warn "Algún paquete opcional no pudo instalarse."
                    }
                    ;;
                yum)
                    sudo_cmd yum install -y "${PKGS_TO_INSTALL[@]}" || {
                        if ! command -v docker >/dev/null 2>&1; then exit 1; fi
                        warn "Algún paquete opcional no pudo instalarse."
                    }
                    ;;
                pacman)
                    sudo_cmd pacman -Sy --noconfirm --needed "${PKGS_TO_INSTALL[@]}" || {
                        if ! command -v docker >/dev/null 2>&1; then exit 1; fi
                        warn "Algún paquete opcional no pudo instalarse."
                    }
                    ;;
                zypper)
                    sudo_cmd zypper --non-interactive install "${PKGS_TO_INSTALL[@]}" || {
                        if ! command -v docker >/dev/null 2>&1; then exit 1; fi
                        warn "Algún paquete opcional no pudo instalarse."
                    }
                    ;;
                apk)
                    sudo_cmd apk add --no-cache "${PKGS_TO_INSTALL[@]}" || {
                        if ! command -v docker >/dev/null 2>&1; then exit 1; fi
                        warn "Algún paquete opcional no pudo instalarse."
                    }
                    ;;
            esac
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Paso 3: Habilitar e iniciar docker
# ------------------------------------------------------------------------------
log "Paso 3/6: Verificando/iniciando el servicio docker..."

if docker info >/dev/null 2>&1; then
    ok "El demonio de Docker ya está activo y responde."
elif command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files docker.service >/dev/null 2>&1; then
    if systemctl is-active --quiet docker 2>/dev/null; then
        ok "Servicio docker activo."
    elif sudo_cmd systemctl enable --now docker; then
        ok "Servicio docker habilitado e iniciado."
    else
        err "No se pudo habilitar/iniciar docker. Revisa: sudo systemctl status docker"
        exit 1
    fi
elif command -v rc-service >/dev/null 2>&1; then
    sudo_cmd rc-service docker start || warn "No se pudo iniciar docker con rc-service."
elif command -v service >/dev/null 2>&1; then
    sudo_cmd service docker start || warn "No se pudo iniciar docker con service."
else
    warn "No se detectó systemd/OpenRC/SysV para iniciar docker automáticamente."
    warn "Si el demonio no responde, inícialo manualmente según tu distribución."
fi

# ------------------------------------------------------------------------------
# Paso 4: Agregar usuario al grupo docker si existe y no pertenece
# ------------------------------------------------------------------------------
log "Paso 4/6: Comprobando pertenencia al grupo docker..."

CURRENT_USER="${USER:-$(id -un)}"
ADDED_TO_DOCKER_GROUP=0

if [[ $EUID -eq 0 ]]; then
    ok "Ejecutando como root; acceso directo a Docker."
elif ! getent group docker >/dev/null 2>&1; then
    warn "No existe el grupo 'docker' en /etc/group (posible Docker rootless o socket personalizado)."
elif id -nG "$CURRENT_USER" 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
    ok "El usuario '${CURRENT_USER}' ya pertenece al grupo docker."
else
    warn "El usuario '${CURRENT_USER}' NO pertenece al grupo docker. Agregando..."
    if command -v usermod >/dev/null 2>&1 && sudo_cmd usermod -aG docker "$CURRENT_USER"; then
        ok "Usuario agregado al grupo docker."
        ADDED_TO_DOCKER_GROUP=1
    elif command -v addgroup >/dev/null 2>&1 && sudo_cmd addgroup "$CURRENT_USER" docker; then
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
    err "Docker no responde. Verifica que el demonio esté iniciado y tu usuario tenga permisos sobre el socket de Docker."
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
