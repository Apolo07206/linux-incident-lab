#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 05: Fechas de modificación inusuales (Timestomping)
# ==============================================================================
# Identificador : TIME-01
# Categoría     : Fechas de modificación inusuales
# Desc. interna : Modifica marcas temporales (mtime/atime) de scripts o archivos
#                 para simular manipulación temporal detectable con stat/find.
# Parámetros    : time_variant (backdated_2021 | recent_spike | future_drift)
# Evidencias    : Discrepancia entre mtime y ctime en stat, o diferencia frente a vecinos.
# Pista sutil   : Las marcas de tiempo de ciertos ficheros no coinciden con el despliegue.
# Limpieza      : Restaurar timestamp al actual con touch o eliminar archivo auxiliar.
# ==============================================================================

catalog_05_emit() {
    local time_variant="${1:-backdated_2021}"

    case "$time_variant" in
        backdated_2021|backdated_2022|recent_spike|future_drift) ;;
        *) time_variant="backdated_2021" ;;
    esac

    case "$time_variant" in
        backdated_2021)
            cat <<'EOF'
# --- [TIME-01] Timestomping retroactivo en archivo auxiliar ---
cat <<'TEOF' > /opt/servicios/inventario/check_legacy.sh
#!/usr/bin/env bash
# Script marcado con fecha antigua artificial
echo "status: legacy-ok"
TEOF
chmod 755 /opt/servicios/inventario/check_legacy.sh
touch -d "2021-03-14 04:12:00" /opt/servicios/inventario/check_legacy.sh
EOF
            ;;
        backdated_2022)
            cat <<'EOF'
# --- [TIME-01] Timestomping retroactivo en utilidad compartida ---
cat <<'TEOF' > /opt/servicios/respaldo/sync_legacy.sh
#!/usr/bin/env bash
# Utilidad auxiliar con marca temporal manipulada
echo "status: sync-ok"
TEOF
chmod 755 /opt/servicios/respaldo/sync_legacy.sh
touch -d "2022-09-19 02:37:00" /opt/servicios/respaldo/sync_legacy.sh
EOF
            ;;
        recent_spike)
            cat <<'EOF'
# --- [TIME-01] Modificación fuera de horario laboral en binario/script ---
printf "# Ajuste temporal de sincronizacion\n" >> /opt/servicios/respaldo/respaldo_diario.sh
touch -d "2026-12-08 03:41:17" /opt/servicios/respaldo/respaldo_diario.sh
EOF
            ;;
        future_drift)
            cat <<'EOF'
# --- [TIME-01] Marca temporal incoherente en archivo de datos ---
printf "registro_control=pendiente\n" > /srv/compartido/documentos/indice_aux.conf
chmod 644 /srv/compartido/documentos/indice_aux.conf
touch -d "2029-01-15 00:00:00" /srv/compartido/documentos/indice_aux.conf
EOF
            ;;
    esac
}

catalog_05_meta() {
    cat <<'EOF'
id=TIME-01
categoria=Fechas de modificación inusuales
pista=Algunas marcas temporales en archivos del sistema no guardan coherencia con la fecha real de instalación.
EOF
}
