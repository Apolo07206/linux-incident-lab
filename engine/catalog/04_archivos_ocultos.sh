#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 04: Archivos y directorios ocultos
# ==============================================================================
# Identificador : HIDDEN-01
# Categoría     : Archivos ocultos
# Desc. interna : Crea directorios o scripts ocultos (prefijo '.') con artefactos
#                 de recopilación simulada en rutas temporales o compartidas.
# Parámetros    : dir_variant (var_tmp_idx | srv_cache | opt_dot)
# Evidencias    : Archivos ocultos detectables con ls -la o find / -name ".*".
# Pista sutil   : Se sospecha presencia de artefactos no listados en vistas estándar.
# Limpieza      : Eliminar archivos ocultos concretos con rm -f y rmdir.
# ==============================================================================

catalog_04_emit() {
    local dir_variant="${1:-var_tmp_idx}"

    case "$dir_variant" in
        var_tmp_idx|srv_cache|opt_dot) ;;
        *) dir_variant="var_tmp_idx" ;;
    esac

    case "$dir_variant" in
        var_tmp_idx)
            cat <<'EOF'
# --- [HIDDEN-01] Directorio oculto en /var/tmp ---
mkdir -p /var/tmp/.sys_idx
cat <<'HIDEOF' > /var/tmp/.sys_idx/.collector.sh
#!/usr/bin/env bash
# Recolección simulada de inventario local sin salida de red
ps -eo pid,user,comm > /var/tmp/.sys_idx/.proc_snap 2>/dev/null || true
HIDEOF
chmod 750 /var/tmp/.sys_idx/.collector.sh
printf "nodo=interno\nestado=espera\n" > /var/tmp/.sys_idx/.state.cfg
chmod 640 /var/tmp/.sys_idx/.state.cfg
EOF
            ;;
        srv_cache)
            cat <<'EOF'
# --- [HIDDEN-01] Archivo oculto en recurso compartido ---
mkdir -p /srv/compartido/documentos/.cache_ext
printf "indice_local=ok\nultimo_lote=192.168.56.10\n" > /srv/compartido/documentos/.cache_ext/.manifesto
chmod 644 /srv/compartido/documentos/.cache_ext/.manifesto
EOF
            ;;
        opt_dot)
            cat <<'EOF'
# --- [HIDDEN-01] Script oculto en /opt/servicios ---
cat <<'HIDEOF' > /opt/servicios/.diag_sync.sh
#!/usr/bin/env bash
date '+%Y-%m-%d %H:%M:%S - heartbeat' >> /var/tmp/.diag_hb.log
HIDEOF
chmod 755 /opt/servicios/.diag_sync.sh
printf "2026-12-08 02:14:00 - heartbeat\n" > /var/tmp/.diag_hb.log
EOF
            ;;
    esac
}

catalog_04_meta() {
    cat <<'EOF'
id=HIDDEN-01
categoria=Archivos ocultos
pista=Revisa detenidamente directorios de trabajo, compartidos y temporales en busca de elementos ocultos.
EOF
}
