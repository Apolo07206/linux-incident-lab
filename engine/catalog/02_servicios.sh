#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 02: Servicios systemd inesperados
# ==============================================================================
# Identificador : SVC-01
# Categoría     : Servicios systemd inesperados
# Desc. interna : Registra una unidad .service no autorizada en /etc/systemd/system/
#                 habilitada en multi-user.target.wants y activa mediante shim.
# Parámetros    : svc_name (net-telemetry | db-sync-agent | sys-health-mon | auth-relay)
#                 run_user (root | www-data)
# Evidencias    : Unidad .service, enlace en wants/, proceso activo, logs en journalctl.
# Pista sutil   : Posible mecanismo de persistencia integrado en la gestión de servicios.
# Limpieza      : Detener unidad, eliminar enlace en wants/ y el archivo .service.
# ==============================================================================

catalog_02_emit() {
    local svc_name="${1:-net-telemetry}"
    local run_user="${2:-www-data}"

    case "$svc_name" in
        net-telemetry|db-sync-agent|sys-health-mon|auth-relay) ;;
        *) svc_name="net-telemetry" ;;
    esac
    case "$run_user" in
        root|www-data) ;;
        *) run_user="www-data" ;;
    esac

    local worker_bin="/usr/local/libexec/.${svc_name}-helper"
    local unit_file="/etc/systemd/system/${svc_name}.service"

    cat <<EOF
# --- [SVC-01] Servicio systemd inesperado (${svc_name}) ---
mkdir -p /usr/local/libexec /etc/systemd/system/multi-user.target.wants /var/log/journal-sim
cat <<'SVCEOF' > "${worker_bin}"
#!/usr/bin/env bash
trap 'exit 0' TERM INT
while true; do
    sleep 5 &
    wait \$! || true
done
SVCEOF
chmod 755 "${worker_bin}"

cat <<'UNITEOF' > "${unit_file}"
[Unit]
Description=Agente auxiliar de telemetria interna (${svc_name})
After=network.target

[Service]
Type=simple
User=${run_user}
ExecStart=${worker_bin}
Restart=always

[Install]
WantedBy=multi-user.target
UNITEOF
chmod 644 "${unit_file}"
ln -sf "${unit_file}" "/etc/systemd/system/multi-user.target.wants/${svc_name}.service"

printf "%s %s systemd[1]: Started Agente auxiliar de telemetria interna (%s).\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${svc_name}" >> "/var/log/journal-sim/${svc_name}.service.log"
printf "%s %s %s[902]: Modulo de sincronizacion inicializado sin verificacion de firma.\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${svc_name}" >> "/var/log/journal-sim/${svc_name}.service.log"
/usr/local/bin/systemctl start "${svc_name}.service"
EOF
}

catalog_02_meta() {
    cat <<'EOF'
id=SVC-01
categoria=Servicios systemd inesperados
pista=Conviene verificar si todos los servicios habilitados al arranque corresponden al inventario aprobado.
EOF
}
