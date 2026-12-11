#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 03: Permisos incorrectos y ACLs inseguras
# ==============================================================================
# Identificador : PERM-01
# Categoría     : Permisos incorrectos
# Desc. interna : Debilita permisos (777 o ACL extendida) en scripts operativos o
#                 directorios de respaldo sin alterar /etc/passwd ni /etc/shadow.
# Parámetros    : mode_variant (world_writable_script | acl_backup_write | sticky_missing)
# Evidencias    : Permisos 0777 o entrada ACL '+' visible con ls -la y getfacl.
# Pista sutil   : Existen archivos administrativos con controles de acceso demasiado amplios.
# Limpieza      : Restaurar permisos originales (750/755) y retirar ACL con setfacl -b.
# ==============================================================================

catalog_03_emit() {
    local mode_variant="${1:-world_writable_script}"

    case "$mode_variant" in
        world_writable_script|acl_backup_write|sticky_missing) ;;
        *) mode_variant="world_writable_script" ;;
    esac

    case "$mode_variant" in
        world_writable_script)
            cat <<'EOF'
# --- [PERM-01] Script administrativo con permisos 777 ---
chmod 0777 /opt/servicios/respaldo/respaldo_diario.sh
printf "%s %s audit: cambio de modo detectado sobre recurso en /opt/servicios/respaldo\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/syslog
EOF
            ;;
        acl_backup_write)
            cat <<'EOF'
# --- [PERM-01] ACL permisiva en directorio de respaldos ---
setfacl -m u:www-data:rwx /var/backups/diarios
setfacl -m u:auditor:rw- /opt/servicios/inventario/app_inventario.py
printf "Respaldo interno pendiente de verificacion\n" > /var/backups/diarios/export_tmp.txt
chmod 666 /var/backups/diarios/export_tmp.txt
EOF
            ;;
        sticky_missing)
            cat <<'EOF'
# --- [PERM-01] Permisos permisivos en directorio compartido ---
mkdir -p /srv/compartido/temporal
chmod 0777 /srv/compartido/temporal
printf "archivo de intercambio interno\n" > /srv/compartido/temporal/pendiente.dat
chmod 0666 /srv/compartido/temporal/pendiente.dat
EOF
            ;;
    esac
}

catalog_03_meta() {
    cat <<'EOF'
id=PERM-01
categoria=Permisos incorrectos
pista=Algunos recursos administrativos o carpetas compartidas podrían permitir escritura a cuentas no autorizadas.
EOF
}
