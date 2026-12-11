#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 08: Grupos, privilegios y sudoers
# ==============================================================================
# Identificador : PRIV-01
# Categoría     : Grupos y privilegios
# Desc. interna : Agrega una regla de sudoers aislada en /etc/sudoers.d/ (validada
#                 con visudo -cf para no romper sudo) o añade un miembro atípico
#                 a un grupo privilegiado existente + traza en auth.log.
# Parámetros    : priv_variant (sudoers_backup | sudoers_www | adm_acl)
# Evidencias    : Archivo en /etc/sudoers.d/, ACL de lectura o registros sudo en auth.log.
# Pista sutil   : Existen indicios de delegación excesiva de privilegios administrativos.
# Limpieza      : Eliminar archivo drop-in en /etc/sudoers.d/ o retirar ACL.
# ==============================================================================

catalog_08_emit() {
    local priv_variant="${1:-sudoers_backup}"

    case "$priv_variant" in
        sudoers_backup|sudoers_www|adm_acl) ;;
        *) priv_variant="sudoers_backup" ;;
    esac

    case "$priv_variant" in
        sudoers_backup)
            cat <<'EOF'
# --- [PRIV-01] Regla sudoers excesiva para cuenta 'backup' ---
cat <<'SUDOEOF' > /etc/sudoers.d/95-soporte-backup.tmp
# Regla temporal dejada sin fecha de expiracion
backup ALL=(root) NOPASSWD: /usr/bin/tar, /usr/bin/find
SUDOEOF
chmod 440 /etc/sudoers.d/95-soporte-backup.tmp
if visudo -cf /etc/sudoers.d/95-soporte-backup.tmp >/dev/null 2>&1; then
    mv /etc/sudoers.d/95-soporte-backup.tmp /etc/sudoers.d/95-soporte-backup
else
    rm -f /etc/sudoers.d/95-soporte-backup.tmp
fi
printf "%s %s sudo:   backup : TTY=pts/2 ; PWD=/var/backups ; USER=root ; COMMAND=/usr/bin/find /etc -name *.conf\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/auth.log
EOF
            ;;
        sudoers_www)
            cat <<'EOF'
# --- [PRIV-01] Regla sudoers inesperada para 'www-data' ---
cat <<'SUDOEOF' > /etc/sudoers.d/96-web-diag.tmp
# Permitir lectura de logs sin contraseña
www-data ALL=(root) NOPASSWD: /usr/bin/tail, /usr/bin/journalctl
SUDOEOF
chmod 440 /etc/sudoers.d/96-web-diag.tmp
if visudo -cf /etc/sudoers.d/96-web-diag.tmp >/dev/null 2>&1; then
    mv /etc/sudoers.d/96-web-diag.tmp /etc/sudoers.d/96-web-diag
else
    rm -f /etc/sudoers.d/96-web-diag.tmp
fi
printf "%s %s sudo: www-data : TTY=unknown ; PWD=/opt/servicios/inventario ; USER=root ; COMMAND=/usr/bin/tail -n 50 /var/log/auth.log\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/auth.log
EOF
            ;;
        adm_acl)
            cat <<'EOF'
# --- [PRIV-01] Acceso privilegiado vía ACL sobre registros sensibles ---
setfacl -m u:www-data:r-- /var/log/auth.log
setfacl -m u:backup:r-- /etc/shadow- 2>/dev/null || true
printf "%s %s audit: ajuste de privilegios de lectura en archivos de auditoria\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/syslog
EOF
            ;;
    esac
}

catalog_08_meta() {
    cat <<'EOF'
id=PRIV-01
categoria=Grupos y privilegios
pista=Conviene revisar la delegación de privilegios administrativos y permisos elevados sobre cuentas de servicio.
EOF
}
