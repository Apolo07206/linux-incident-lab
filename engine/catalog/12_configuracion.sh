#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 12: Archivos de configuración modificados
# ==============================================================================
# Identificador : CFG-01
# Categoría     : Archivos de configuración modificados
# Desc. interna : Modifica configuraciones locales no críticas (/etc/hosts o
#                 configuración interna de aplicación) sin tocar SSH, sudo ni PATH.
# Parámetros    : cfg_variant (hosts_redirect | app_debug_flag | cron_allow_drift)
# Evidencias    : Entradas anómalas en /etc/hosts, app.conf o /etc/cron.allow.
# Pista sutil   : Se sospechan cambios no aprobados en archivos de configuración local.
# Limpieza      : Revertir la línea añadida o eliminar el archivo auxiliar.
# ==============================================================================

catalog_12_emit() {
    local cfg_variant="${1:-hosts_redirect}"

    case "$cfg_variant" in
        hosts_redirect|app_debug_flag|cron_allow_drift) ;;
        *) cfg_variant="hosts_redirect" ;;
    esac

    case "$cfg_variant" in
        hosts_redirect)
            cat <<'EOF'
# --- [CFG-01] Entrada inusual añadida en /etc/hosts ---
printf "127.0.0.1\tactualizaciones-internas.local telemetria-mirror.lan\n" >> /etc/hosts
printf "%s %s audit: modificacion detectada en archivo de resolucion local\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/syslog
EOF
            ;;
        app_debug_flag)
            cat <<'EOF'
# --- [CFG-01] Configuración alterada en servicio de inventario ---
cat <<'CFGEOF' > /opt/servicios/inventario/app.conf
[general]
puerto=8080
modo_depuracion=true
permitir_volcado_local=si
# Cambio aplicado sin ticket de control
ruta_export=/var/tmp/.inv_dump
CFGEOF
chmod 644 /opt/servicios/inventario/app.conf
EOF
            ;;
        cron_allow_drift)
            cat <<'EOF'
# --- [CFG-01] Autorización inesperada en /etc/cron.allow ---
cat <<'CFGEOF' > /etc/cron.allow
root
www-data
backup
CFGEOF
chmod 644 /etc/cron.allow
EOF
            ;;
    esac
}

catalog_12_meta() {
    cat <<'EOF'
id=CFG-01
categoria=Archivos de configuración modificados
pista=Algunos archivos de configuración de servicios o del sistema podrían haber sufrido alteraciones recientes.
EOF
}
