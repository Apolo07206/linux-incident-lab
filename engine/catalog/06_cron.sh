#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 06: Tareas programadas sospechosas (cron)
# ==============================================================================
# Identificador : CRON-01
# Categoría     : Tareas programadas sospechosas
# Desc. interna : Instala una tarea programada inesperada en /etc/cron.d/ o
#                 crontab de servicio que ejecuta un script benigno periódico.
# Parámetros    : cron_name (sys-health-sync | log-rotate-ext | metric-push)
#                 target_script (ruta permitida predefinida)
# Evidencias    : Archivo en /etc/cron.d/, entradas CRON en /var/log/cron.log.
# Pista sutil   : Se sospecha ejecución periódica automatizada fuera de ventana.
# Limpieza      : Eliminar el archivo en /etc/cron.d/ y el script asociado.
# ==============================================================================

catalog_06_emit() {
    local cron_name="${1:-sys-health-sync}"
    local target_variant="${2:-tmp_collector}"

    case "$cron_name" in
        sys-health-sync|log-rotate-ext|metric-push) ;;
        *) cron_name="sys-health-sync" ;;
    esac
    case "$target_variant" in
        tmp_collector|opt_diag|spool_sync) ;;
        *) target_variant="tmp_collector" ;;
    esac

    local script_path="/var/tmp/.sys_idx/.collector.sh"
    case "$target_variant" in
        tmp_collector) script_path="/var/tmp/.sys_idx/.collector.sh" ;;
        opt_diag)      script_path="/opt/servicios/.diag_sync.sh" ;;
        spool_sync)    script_path="/var/spool/.sync_agent.sh" ;;
    esac

    cat <<EOF
# --- [CRON-01] Tarea programada sospechosa (${cron_name}) ---
mkdir -p "\$(dirname "${script_path}")"
if [[ ! -f "${script_path}" ]]; then
cat <<'CSCRIPT' > "${script_path}"
#!/usr/bin/env bash
date '+%Y-%m-%d %H:%M:%S - task-run' >> /var/tmp/.cron_trace.log
CSCRIPT
chmod 750 "${script_path}"
fi

cat <<'CRONEOF' > "/etc/cron.d/${cron_name}"
# Tarea de sincronizacion no documentada en mantenimiento estandar
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
*/5 * * * * root ${script_path} >/dev/null 2>&1
CRONEOF
chmod 644 "/etc/cron.d/${cron_name}"

printf "%s %s CRON[412]: (root) CMD (%s >/dev/null 2>&1)\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${script_path}" >> /var/log/cron.log
printf "%s %s CRON[412]: (root) CMD (%s >/dev/null 2>&1)\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${script_path}" >> /var/log/journal-sim/cron.service.log
EOF
}

catalog_06_meta() {
    cat <<'EOF'
id=CRON-01
categoria=Tareas programadas sospechosas
pista=Se observan indicios de ejecución repetitiva a intervalos regulares en tareas programadas.
EOF
}
